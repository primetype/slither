//! §16.4's `core::Endpoint<I: Identity>` — the sans-io endpoint core.
//!
//! One socket's worth of protocol state: the stage-0 introduction queue
//! (§6.3), the timestamp guard (§17.1), the index and static tables
//! (§17.2–17.4), every in-flight outbound initiation (§5.5), and, on a KEM
//! endpoint, ruling 289's message-1 reassembly table ([`frag_table`]). It
//! reads no clock, performs no I/O, and spawns nothing.
//!
//! # The drain contract
//!
//! Every mutating call is followed by draining [`poll_output`] to the
//! terminal `Timeout(Option<Instant>)`, which is both the drain sentinel
//! and the next-deadline announcement. **Output order within one drain is
//! generation order** and is normative (§16.4).
//!
//! # What arrives where
//!
//! * A `PKT_HANDSHAKE_INIT` that passes §3.1's exact-length gate and mac1
//!   is charged to ruling 302's endpoint-wide [`bucket`] (an empty bucket
//!   is a silent drop), then offered to the queue at **0 DH** and surfaces
//!   as `IntroReady`.
//! * A `PKT_HANDSHAKE_RESP` is matched **by index, never by address**
//!   (§5.5 step 4), and completes the pending it belongs to.
//! * A `PKT_DATA` routes by `receiver_index` to a live session, or is
//!   dropped. §17.3's corollary — "a datagram that routes by index but
//!   fails to open touches nothing" — is the connection core's to keep;
//!   the endpoint's part is that a miss changes nothing here.
//!
//! Those three are a DH endpoint's. A KEM endpoint admits `INIT_FRAG`,
//! `RESP_FRAG` and `PKT_DATA` instead (ruling 288 item 3): an `INIT_FRAG`
//! that passes the KEM gate and mac1 goes to [`frag_table`], and the
//! message 1 it completes is charged to the same bucket and offered to the
//! same queue; a `RESP_FRAG` is dropped until the KEM dial is built; a
//! `PKT_DATA` routes as above.
//!
//! # §5.4's three-valued rule, all three rows
//!
//! **[corrected 2026/08/18 — ruling 264]** *This section described LIVE as
//! a slice boundary that "still returns `AcceptError::Stale`". It has not
//! been one for several slices, and the paragraph outlived its subject.*
//!
//! §5.4's post-`ss` responder rule is three-valued: **LIVE** / **PENDING**
//! / **NONE**, and all three are implemented. NONE landed in slice 2a;
//! **PENDING** with ruling 91, which pulled §6.5's routing and §6.6's
//! internal tie-break forward — [`routing`] holds both, and §6.4's PENDING
//! branch is in [`staged`]'s `accept()`.
//!
//! **LIVE is [`staged`]'s `accept()` too**, and it is the basis check, not
//! a blanket refusal, that keeps §16.1's **one session per peer static**:
//! a candidate whose timestamp is strictly greater than the row's
//! `replacement_basis` is admitted and the old connection is retired with
//! `EndpointOutput::Replaced`; one that is not is refused; and a row with
//! **no** basis — a connection we dialled, so we hold no timestamp of this
//! peer's — refuses and emits `EndpointOutput::Contested`, which is §7.5's
//! probe asking the live peer whether it is still there (ruling 36).
//!
//! §6.5 is complete, step 4 included: **[RATIFIED 2026/08/15 — ruling 92]**
//! gave `read_identity` the `now` §6.6's guard record needs, which is what
//! the verb had been blocked on.
//!
//! [`poll_output`]: Endpoint::poll_output

pub(crate) mod bucket;
pub(crate) mod frag_table;
pub(crate) mod guard;

// §6.5/§6.6's acceptance tests, written independently from `SPEC.md` by an
// author working in an isolated git worktree, blind to this directory
// (working rule 6). Declared at integration so neither agent could reach
// the other's file.
pub(crate) mod handshake;
pub(crate) mod intro_queue;
pub(crate) mod kem_dial;
pub(crate) mod kem_responder;
mod kem_tiebreak;
pub(crate) mod resp_frag_table;
pub(crate) mod routing;
pub(crate) mod staged;
pub(crate) mod tables;
#[cfg(test)]
mod tests;
pub(crate) mod unconfirmed;

// Ruling 284's clock-horizon acceptance tests. This declaration first
// claimed the file was "authored separately from the deadline
// implementation (working rule 6)" — it was not: both arrived in one
// commit from one external author (PR #1, `fcc182a`), with no blind
// split. Corrected by ruling 286.
#[cfg(test)]
mod tests_safe_arithmetic;

#[cfg(test)]
mod tests_family_seam;

// Ruling 302's acceptance tests, written blind.
#[cfg(test)]
mod tests_bucket;

// Ruling 289's responder-reassembly acceptance tests, written blind.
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
/// or is cancelled. §5.5.
///
/// **Every field marked "fresh every attempt" is exactly that** — §5.5 rule
/// 2: *"Every retransmit is a completely fresh initiation — new ephemeral,
/// new random index, new strictly-greater timestamp."*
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
    /// suite: **fixed, not exponential** — §13's exponential PTO governs
    /// the data path alone. A KEM dial's doubling schedule is
    /// `kem_dial.rs`'s (ruling 297). `Unreachable` keeps an interval beyond
    /// the platform clock's horizon logically armed without announcing or
    /// firing it (ruling 284).
    next_retransmit: Deadline,
    /// `HANDSHAKE_GIVEUP` after the **first** attempt, never re-based by a
    /// retransmit, on a DH suite; a KEM dial arms it when its seventh
    /// attempt is built (ruling 297, `kem_dial.rs`). It remains logically
    /// armed as `Unreachable` if that sum is outside the platform clock's
    /// horizon.
    give_up_at: Deadline,
    /// §5.5 rule 3: one completion attempt per retransmit interval.
    attempt_spent: bool,
    /// Whether **any** attempt has reached the wire. Ruling 72.
    ///
    /// `false` means every interval so far failed *locally* — the identity
    /// would not open, or msg1 would not write on it — so not one msg1
    /// exists for the peer to have ignored. A give-up in that state is
    /// [`ConnectError::Local`], not [`ConnectError::TimedOut`]; see
    /// [`build_attempt`](Endpoint::build_attempt).
    attempted: bool,
    /// The pre-shared key this dial was asked for — `()` on an `IK`
    /// suite (ruling 280).
    ///
    /// Held for the pending's whole life rather than consumed by the
    /// first attempt, because **every retransmit rebuilds msg1** on a
    /// fresh ephemeral (§5.5) and therefore re-mixes it. It is also what
    /// §6.6's internal tie-break reads: that path completes an inbound
    /// initiation from the very peer this dial names, with no application
    /// in the loop to be asked.
    psk: crate::identity::PskOf<I>,
    /// Whether this pending actually took a §17.1 pin.
    ///
    /// A pin **never creates an entry**, so a dial to a static nobody has
    /// recorded takes none. Releasing unconditionally would then decrement
    /// a pin somebody else took later — on §5.4's PENDING row that is a
    /// staged mid-state's pin, and stripping it lets §17.1's "never evicted
    /// while a staged mid-state exists" fail silently, aging the entry out
    /// at `TS_GUARD_ORPHAN_TTL`. Pin and release must agree, so the answer
    /// is carried rather than assumed. (The staged path already does this
    /// via `guard_pin: Option<Vec<u8>>`; this is the same discipline.)
    guard_pinned: bool,
}

/// §16.4's endpoint core.
pub(crate) struct Endpoint<I: Identity> {
    config: Config,
    identity: I,
    /// Our static's canonical §2.4 octets, cached: mac1 keying and every
    /// table read want them, and `public_static()` promises to be cheap.
    our_static_bytes: Vec<u8>,
    /// mac1 keyed on **our** static — the key an inbound packet is verified
    /// against, because we are its recipient.
    our_mac1: Mac1Key,
    /// §16.6's one seeded endpoint RNG: every index, every jitter draw and
    /// every connection sub-seed comes from it.
    rng: ChaCha20Rng,
    outputs: VecDeque<EndpointOutput<I::Suite>>,
    intros: IntroQueue<I>,
    /// Ruling 302's one endpoint-wide token bucket, charged by
    /// [`charge_message1`](Endpoint::charge_message1) and nothing else.
    bucket: IntroBucket,
    /// Ruling 289's responder reassembly table: KEM message-1 partials,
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
    /// The KEM responder's state: ruling 296's unconfirmed set, ruling
    /// 293's fault counts, and the outcomes slice S10's shell drains (KEM
    /// endpoints only; empty on a DH endpoint). Slice S5.
    kem: self::kem_responder::KemResponder<I>,
    /// The KEM initiator's dials beside their [`Pending`] records, and the
    /// signals slice S10's shell drains (KEM endpoints only; empty on a DH
    /// endpoint). Slice S6.
    kem_dials: self::kem_dial::KemDials,
    guard: TimestampGuard,
    indices: IndexTables,
    statics: StaticMap,
    /// Keyed order, so a drain over several pendings is deterministic —
    /// §16.4 makes generation order normative and a `HashMap` would make it
    /// a coin toss.
    pendings: BTreeMap<ConnectionId, Pending<I>>,
    /// §17.2's endpoint-global monotonic forcing. Survives across
    /// connection generations, so close-and-reconnect still emits strictly
    /// greater.
    last_init_timestamp: Option<Timestamp>,
    next_connection: u64,
}

impl<I: Identity> Endpoint<I> {
    /// §16.4's constructor.
    ///
    /// `rng_seed` seeds the **one** endpoint RNG (§16.6). A build that lets
    /// a caller choose it is security-relevant — indices must be
    /// unpredictable off-path, which is what §5.5's on-path-only completion
    /// spend rests on — and that is why this core is crate-internal in this
    /// slice: publishing the constructor is a decision for the slice that
    /// has an opinion about the public surface.
    ///
    /// `now` is the instant ruling 302's bucket starts full at.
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

    /// Our static's canonical §2.4 octets.
    pub(crate) fn our_static(&self) -> &[u8] {
        &self.our_static_bytes
    }

    /// Message 1s ruling 302's bucket has dropped since this endpoint was
    /// built: one endpoint-wide count, keyed on nothing, saturating at
    /// `u64::MAX`. It is readable at any time, and it is the only record of
    /// a drop: there is no trace event per drop (ruling 308).
    pub(crate) fn intro_rate_drops(&self) -> u64 {
        self.bucket.dropped()
    }

    /// Ruling 302's **one charge function**: take a token from the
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
    /// and [`route_initiation`](Self::route_initiation) (§6.5, between steps
    /// 1 and 2); on the KEM family from
    /// [`handle_kem_datagram`](Self::handle_kem_datagram), when a fragment
    /// completes a message 1 in ruling 289's reassembly table, before the
    /// message is parked. Never for a retry of a parked entry (ruling 293:
    /// retries are counted per entry and uncharged), never for the
    /// initiator's message 2, and never a second time for a message already
    /// charged.
    pub(crate) fn charge_message1(&mut self, now: Instant) -> bool {
        self.bucket.try_take(now)
    }

    /// §17.1's recorded greatest initiation timestamp for a peer static.
    ///
    /// `None` covers both "no entry" and "an entry holding no record" — a
    /// pin-only entry left behind by mitigation (i)'s revert. The two are
    /// deliberately indistinguishable here because they are
    /// indistinguishable to the protocol: neither refuses any timestamp.
    pub(crate) fn greatest(&self, peer_static: &[u8]) -> Option<Timestamp> {
        self.guard.greatest(peer_static)
    }

    /// §17.1's live pin count for a peer static.
    ///
    /// Exists for one reason, stated plainly: the pin **count** is otherwise
    /// unobservable, and an over-release — a pending releasing a pin it
    /// never took — has no other consequence a test can reach. Its one
    /// visible effect is early aging, and ruling 70's own alias masks that:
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

    /// The number of §17.1 provisional records outstanding for a peer
    /// static — one per chain that authenticated it and has been neither
    /// accepted nor ended. `0` for an absent entry.
    ///
    /// **Contract G7 (PROVISIONAL Q12(a)).** Test-only reading, no
    /// behaviour. Like [`guard_pins`](Self::guard_pins) it exists because
    /// the quantity is otherwise unobservable: a record left outstanding
    /// below another, greater one changes no [`greatest`](Self::greatest).
    pub(crate) fn guard_outstanding(&self, peer_static: &[u8]) -> usize {
        self.guard.outstanding(peer_static)
    }

    /// §17.4's `replacement_basis` for a peer static.
    ///
    /// `None` — this endpoint holds no connection for that static.
    /// `Some(None)` — **we dialled** it, and won or was never raced.
    /// `Some(Some(t))` — **we responded** to it, at initiation timestamp `t`
    /// — including a dial that **lost** §6.7's tie-break and installed as
    /// responder over §6.6 step 4.
    ///
    /// Not part of §16.4's API. **[corrected 2026/08/18 — ruling 264]**
    /// *This said §6.4's proven-LIVE admission "is still a later slice, so
    /// without an accessor the field is written and never checked". It is
    /// checked: [`staged`]'s `accept()` reads `replacement_basis` off the
    /// static row directly, and the module doc above records the correction
    /// in full.* What the accessor is for now is **observation** — every
    /// caller is a test, which is why it stays `pub(crate)` and costs the
    /// public surface nothing.
    pub(crate) fn replacement_basis(&self, peer_static: &[u8]) -> Option<Option<Timestamp>> {
        self.statics
            .get(peer_static)
            .map(|entry| entry.replacement_basis)
    }

    /// §17.4's hint set: **the pending tables' dialled addresses alone**.
    ///
    /// A projection over the static map rather than a stored set — §17.4
    /// defines the hint set as being those addresses, so deriving it makes
    /// "established connections contribute no hints" true by construction.
    ///
    /// §6.5 step 2 consults the same projection through
    /// [`is_hinted`](Self::is_hinted); this accessor is the *observable*
    /// form of it, sorted so a test can compare a set without depending on
    /// `HashMap` iteration order.
    pub(crate) fn hints(&self) -> Vec<SocketAddr> {
        let mut hints: Vec<SocketAddr> = self.statics.hints().collect();
        hints.sort_unstable();
        hints
    }

    // ═══════════════════════════════════════════════════════════════════
    // §16.4's drain
    // ═══════════════════════════════════════════════════════════════════

    /// Drain one output. Terminates in `Timeout`, which announces the next
    /// deadline (§16.4, §16.5).
    pub(crate) fn poll_output(&mut self) -> EndpointOutput<I::Suite> {
        match self.outputs.pop_front() {
            Some(output) => output,
            None => EndpointOutput::Timeout(self.deadline()),
        }
    }

    /// The next deadline, read **without** popping (**[RATIFIED 2026/08/18
    /// — ruling 262]**).
    ///
    /// The connection core's twin, on the same argument: this is exactly the
    /// value [`poll_output`](Self::poll_output)'s terminal `Timeout` carries,
    /// and [`deadline`](Self::deadline) is already a `&self` scan over
    /// §16.5's three timer families (five on a KEM endpoint). Reading it
    /// here costs a caller nothing and, unlike `poll_output`, cannot consume
    /// an output the caller was not asked to handle.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.deadline()
    }

    /// §16.5, verbatim: *"The endpoint core's deadline is the min over its
    /// pendings' retransmit/give-up deadlines, the parked intros'
    /// expiries, and the timestamp-guard orphan aging (§17.1)."*
    ///
    /// On a DH endpoint that sentence is the complete list of endpoint-core
    /// timers, so this is a scan over exactly three families. A timer wheel
    /// buys nothing at these cardinalities; slice 3 may replace it when it
    /// builds §16.5's timer table.
    ///
    /// On a KEM endpoint two more families join the scan, a fourth and a
    /// fifth member: ruling 289's message-1 partials, each removed
    /// [`FRAG_PARTIAL_TTL`] after its first fragment (ruling 289 item 10;
    /// ruling 308 answer 10), and ruling 296's unconfirmed responder
    /// sessions, each reaped [`UNCONFIRMED_LIFETIME`] after its message 2
    /// (ruling 296 item 2; the value is provisional). §16.5's sentence names
    /// neither yet: the amendments that would are proposed, not applied. A
    /// DH endpoint's partial table and unconfirmed set are always empty, so
    /// there both members are `None` and the sentence still describes the
    /// scan exactly.
    ///
    /// [`FRAG_PARTIAL_TTL`]: constants::kem::FRAG_PARTIAL_TTL
    /// [`UNCONFIRMED_LIFETIME`]: constants::kem::UNCONFIRMED_LIFETIME
    ///
    /// The guard's own deadline needs no clock at all: ruling 73 stamps an
    /// orphan with the instant its last **key-holder** pin was released,
    /// and ruling 80 gives every releasing verb a `now` to stamp with, so
    /// the deadline is a stored value plus a constant. Ruling 284 narrows
    /// the announced minimum to representable sums; unreachable logical
    /// timers remain in their owning state.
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
        // KEM endpoints only (empty on a DH endpoint): ruling 296's reap of
        // unconfirmed responder sessions, a member §16.5's sentence above
        // does not list either (slice S5; SPEC.md is not amended for it).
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
    // §16.6 — the seeded RNG
    // ═══════════════════════════════════════════════════════════════════

    /// §16.6's per-connection sub-seed, **drawn even while unused**, and —
    /// **[rulings 259(viii), 282]** — §10.2's advertised windows and §7.5's
    /// liveness profile stamped on it.
    ///
    /// The parenthesis in §16.6 is written for exactly this slice: the
    /// connection core uses no randomness until slice 4, and omitting the
    /// draw now would silently shift every seeded test's index and jitter
    /// sequence when slice 4 added it.
    ///
    /// The windows ride here because this is the **one** place both birth
    /// paths pass through — `mint_pending`'s `connect()` and `staged`'s
    /// `accept()` — so the two cannot advertise different policy, and the
    /// draw order §16.6 pins is untouched: the RNG is read exactly as
    /// before, and the windows are a `Copy` read off the config.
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

    /// §5.5 rule 2's `RETRANSMIT_BASE + U[0, RETRANSMIT_JITTER_MAX]`.
    ///
    /// A modulo draw. The bias against a 333 ms bound from a 32-bit draw is
    /// on the order of 2⁻²⁴ and this is scheduling jitter, not key
    /// material; the unpredictability requirement in §16.6 is on **indices**.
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
    // §17.2 — the outbound timestamp
    // ═══════════════════════════════════════════════════════════════════

    /// §5.3's initiation timestamp: the wall clock, **forced strictly
    /// greater** than the last this endpoint emitted.
    ///
    /// Endpoint-global (§17.2), so a retransmit stays admissible when a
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
    // §5.5 — outbound initiation
    // ═══════════════════════════════════════════════════════════════════

    /// §16.4's `mint_pending` — the first half of ruling 90's split.
    ///
    /// Refuses a static that already has a connection — live or still
    /// dialling. `AlreadyConnected` for a live one is documentation
    /// obligation #1 ("reconnecting is `close()` then dial"); for a
    /// *pending* one it is forced by §16.1, since admitting a second dial
    /// would let both complete and leave two sessions on one static.
    ///
    /// # It costs **0 DH**, and that is the whole point (**ruling 90**)
    ///
    /// Nothing here opens the identity or touches hiss: it draws an id, a
    /// sub-seed and the peer's mac1 key, writes §5.4's PENDING row and takes
    /// §17.1's pin. §6.1's two initiator DH are
    /// [`start_attempt`](Self::start_attempt)'s, which §6.2 puts on the
    /// driver task.
    ///
    /// That split is what lets §16.2's non-`async` `connect()` answer
    /// §16.1's NONE/PENDING/LIVE test **from this map**, at the instant of
    /// the call, instead of from a shell-side mirror of it. Ruling 87
    /// described this factoring; before ruling 90 the code did not have it,
    /// and the price was a second record of a security invariant.
    ///
    /// # The pending exists before its first attempt does
    ///
    /// Between this call and the first [`start_attempt`](Self::start_attempt)
    /// the pending is real — it holds the static, the pin and the give-up
    /// deadline — but `attempted` is `false`, no index is minted and no msg1
    /// exists. `next_retransmit` is `now`, so §16.5's retransmit pass builds
    /// the first attempt if nothing else does, and a give-up reached in that
    /// state reports [`ConnectError::Local`] (ruling 72), which is the
    /// truthful verdict for a dial no peer was ever told about.
    pub(crate) fn mint_pending(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        remote_static: PublicKeyOf<I>,
        psk: crate::identity::PskOf<I>,
    ) -> Result<(ConnectionId, Connection<I::Suite>), ConnectError> {
        // KEM arm, built by slice S6 (the KEM initiator dial). The
        // dial below frames message 1 into one classical Init packet; a KEM
        // message 1 does not fit one datagram (ruling 288) and is sent as
        // fragments, which this core does not build yet. Without this arm
        // a KEM identity's dial put a 3 522-byte 0x01 datagram on the wire.
        // Refused before any state is touched or any key opened. `Local`
        // stands in until S6 builds the dial: its doc promises the cause on
        // `slither::io`, which this WARN line supplies.
        if <<I::Suite as crate::packet::Channel>::Family as crate::packet::FamilyKind>::IS_KEM {
            tracing::warn!(
                target: "slither::io",
                verb = "connect",
                stage = "kem dial",
                "the ML-KEM dial is not built yet (slice S6): refused"
            );
            return Err(ConnectError::Local);
        }
        // The KEM dial is built (`kem_dial.rs`), but this refusal stays:
        // three tests in tests_family_seam.rs pin it, and the switch to
        // `return self.mint_kem_pending(now, remote, remote_static, psk);`
        // is a separate change.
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
                // §17.4: `None` while this is merely a dial. The install
                // writes the real answer — `None` again for a msg2
                // completion, `Some(t)` for §6.6 step 4's admission.
                replacement_basis: None,
                // No tie-break has written this static's guard entry.
                guard_exempt: false,
            },
        );
        // §17.1: an in-flight outbound pending pins its static's guard
        // entry — and a pin never creates one, so for a static we have
        // only ever dialled this is a no-op, which is exactly §17.1's
        // "we hold no entry at all".
        //
        // Ruling 77 names an in-flight outbound pending among the
        // key-holder pins: it exists because *this* application asked for
        // it, and no remote party can mint one.
        pending.guard_pinned = self.guard.pin(&key, guard::PinKind::KeyHolder);

        self.pendings.insert(conn, pending);

        Ok((conn, Connection::connecting(sub_seed)))
    }

    /// §16.4's `start_attempt` — the second half of ruling 90's split, and
    /// where §6.1's **2 initiator DH** are spent.
    ///
    /// A no-op for an unknown `conn`, and that is a live case rather than
    /// defensive decoration: ruling 50's cancel retires the pending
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
    /// is what makes §5.5's "every retransmit is a completely fresh
    /// initiation" true by construction rather than by discipline.
    fn build_attempt(&mut self, now: Instant, pending: &mut Pending<I>) {
        // Slice S6: a KEM dial's attempts are `kem_dial.rs`'s (ruling 297).
        if <<I::Suite as Channel>::Family as FamilyKind>::IS_KEM {
            return self.build_kem_attempt(now, pending);
        }
        // Retire the previous attempt's route first: §5.5 requires a
        // completion to match the *current* attempt's index, so a msg2 for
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
        // Ruling 72 is explicit that a local fault is *ours* and
        // **transient**, and S21 treats a momentarily locked enclave as
        // expected; killing a dial on one bad interval would convert the
        // transient into a terminal, which is not what a taxonomy fix is
        // for. So the attempt is simply not built and the train continues —
        // the next retransmit tries again, on a fresh `open()`.
        //
        // What the ruling *does* buy is the verdict at the end of the
        // train: `attempted` stays `false` while no msg1 has reached the
        // wire, and a give-up in that state reports `ConnectError::Local`
        // rather than blaming a peer that was never sent anything. See
        // `expire_pendings`.
        //
        // Ruling 79: the detail the variant cannot carry rides §18.2's
        // `slither::io` instead — the provider's own error and the verb
        // that met it. The verb is `connect`: §5.5's retransmits all belong
        // to the one dial the application asked for.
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
                    // The label is operator-facing and kept as it was when the
                    // steps lived on `Handshake`, whichever trait carries them now.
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
    /// §6.4's PENDING branch on the loser side.
    ///
    /// **§17.1's `HANDSHAKE_GIVEUP` extension is armed here**, before the
    /// unpin, when the row says a tie-break wrote this static's guard
    /// entry. §17.1 dates that window from the connection's death, and for
    /// a pending this *is* the death — the give-up expiry that §17.1 names
    /// explicitly ("if that outbound never completed"), or a cancellation.
    /// Arming before releasing also keeps `unpin` from deleting the entry
    /// outright when the record is the only thing on it.
    fn drop_pending(&mut self, now: Instant, conn: ConnectionId) -> Option<Pending<I>> {
        // Slice S6: a KEM dial also holds an attempt's session route and
        // partials (ruling 297 RD3).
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
    // §16.4 — inbound datagrams
    // ═══════════════════════════════════════════════════════════════════

    /// §16.4's `handle_datagram`.
    pub(crate) fn handle_datagram(
        &mut self,
        now: Instant,
        src: SocketAddr,
        datagram: &[u8],
    ) -> Disposition {
        // A KEM endpoint has its own gate (ruling 288 item 3); the DH path
        // below is the DH family's alone.
        if <<I::Suite as Channel>::Family as FamilyKind>::IS_KEM {
            return self.handle_kem_datagram(now, src, datagram);
        }
        // §3.1's gate: `None` **is** the drop — no error, no trace, no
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
                // §6.5 step 1 ends here: length gate, classify, mac1 —
                // one keyed hash, 0 DH, and a failure is the silent drop.
                if !self.our_mac1.verify(preimage, mac1) {
                    return Disposition::Done;
                }
                // Ruling 302: one token per complete, mac1-valid message 1,
                // before it is queued or read — §6.3's dedup, the hint check
                // and the eager read all come after. An empty bucket is a
                // silent drop of well-formed traffic, counted and nothing
                // else.
                if !self.charge_message1(now) {
                    return Disposition::Done;
                }
                // §6.5 steps 2–3. **Still 0 DH unless `src` is a hint**,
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
    /// §3.1's KEM gate, mac1 on every fragment, ruling 289's reassembly,
    /// ruling 302's one charge, and §6.3's park.
    ///
    /// Every drop here is silent: no output, no error, no trace. One drop is
    /// counted: a complete message 1 whose charge is refused, which the
    /// bucket counts ([`intro_rate_drops`](Self::intro_rate_drops)). No
    /// other drop on this path is counted; the test build's count of mac1
    /// verifications counts checks, not drops.
    ///
    /// * The gate (ruling 288 item 3, ruling 289's length gate) admits only
    ///   `INIT_FRAG`, `RESP_FRAG` and `DATA`, each fragment at the exact
    ///   length its parameter set and `frag_index` prescribe. A DH `INIT`
    ///   dies at its type byte, a fragment of the other parameter set on its
    ///   length, and a fragment whose index is at or above the count on its
    ///   index: all before mac1.
    /// * **mac1 is verified on every `INIT_FRAG`, against our static, before
    ///   the fragment is buffered** (ruling 289), so the table holds nothing
    ///   from anyone who does not know our public key.
    /// * The fragment then goes to the [reassembly table](frag_table). **A
    ///   partial elicits nothing**: no reply and no output until a message 1
    ///   is complete.
    /// * A complete message 1 is charged to ruling 302's bucket exactly once
    ///   (item 2), before it is queued or read. It has already left the
    ///   table (ruling 289 item 6), so a refused charge drops it and leaves
    ///   nothing behind; no token is returned.
    /// * A charged message 1 then meets §6.5's hint check and, from a
    ///   hinted source, the eager read
    ///   ([`kem_route_initiation`](Self::kem_route_initiation), slice S7):
    ///   a claim naming a pending dial goes to §6.6's KEM internal route; a
    ///   hinted message 1 whose eager read hiss refuses as malformed is
    ///   dropped silently; anything else is offered to §6.3's queue as an
    ///   `Intro`, exactly as a DH `INIT` is (parked, or refreshing the
    ///   source's parked entry, or dropped, by the queue's rules), and the
    ///   queue stores the reassembled Noise message.
    ///
    /// A `RESP_FRAG` goes to the KEM dial's message-2 reassembly
    /// ([`kem_resp_frag`](Self::kem_resp_frag), slice S6). A `DATA` packet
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
            // Slice S6: the initiator's message-2 reassembly.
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
                // Slice S5: an unconfirmed session's route is reserved in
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

    /// §6.3's arrival, and the `IntroReady` it may surface.
    fn park_initiation(&mut self, now: Instant, src: SocketAddr, sender_index: u32, msg1: &[u8]) {
        let outcome = self.intros.arrive(now, src, sender_index, msg1);
        if let Some(evicted) = outcome.evicted {
            // Ruling 261: traced, then released.
            self.release_evicted_chain(now, src, evicted);
        }
        match outcome.arrival {
            Arrival::Parked(id) => self.emit(EndpointOutput::IntroReady(id, src)),
            // §6.3 rule 5: a replacement is transparent — same `IntroId`,
            // newest bytes, and **no second surfacing**.
            Arrival::Refreshed(_) | Arrival::Dropped => {}
        }
    }

    /// §5.5 rules 3–5: complete a pending from its msg2.
    ///
    /// The order is what makes §5.5's claim true — *"a guessed-index or
    /// mac1-invalid msg2 can never spend anything"*:
    ///
    /// 1. exact length (already done by §3.1's gate, ruling 65);
    /// 2. **index** match against the current attempt — and **the source
    ///    address is deliberately ignored**, because the initiator anchors
    ///    at the address it dialled and the peer roams in later (§7.3);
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

        // §5.5 rule 5: our receiver index is our own `sender_index`; the
        // peer's is the response's. §5.5 rule 4: the anchor is the address
        // we **dialled**, not wherever the msg2 came from.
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
        // The static stays claimed by this connection. §17.4: `None` when
        // we dialled — "a `connect()` completed by msg2 … neither teaches
        // us any timestamp of the peer's, because msg2 carries no payload".
        // §6.6 step 4 is the other way a dialled row installs, and it is
        // the one that writes `Some(t)`.
        self.statics.promote(&key, None);

        // §16.4 ruling 106: msg2 completed a dial we initiated.
        self.emit(EndpointOutput::ToConnection(
            conn,
            Install {
                session,
                role: Role::Initiator,
                // Ruling 200: we dialled and msg2 completed it, so the
                // anchor is the address `connect()` was given. Validated.
                anchor_from_msg1: false,
            },
        ));
    }

    /// §7.7's epoch size, for hiss's ratcheting datagram split.
    ///
    /// Config-supplied (**ruling 82**), defaulting to `REKEY_EPOCH_MSGS`.
    /// The override is a **test-only** facility and
    /// [`Config::with_epoch_size`](crate::config::Config::with_epoch_size) says so
    /// in the terms §16.6 uses for the RNG seed; the ratchet itself is
    /// hiss's, and nothing in this crate inspects or drives an epoch.
    fn epoch_size(&self) -> NonZeroU64 {
        self.config.epoch_size()
    }

    // ═══════════════════════════════════════════════════════════════════
    // §16.5 — timers
    // ═══════════════════════════════════════════════════════════════════

    /// §16.4's `handle_timeout`. **Idempotent**: every due deadline is
    /// disarmed or advanced before its logic runs, so calling twice at one
    /// instant is a no-op the second time.
    ///
    /// # §16.5's equal-deadline order, exhaustive and normative (**ruling 76**)
    ///
    /// The four endpoint deadline families §16.5 names run in this order and
    /// no other:
    ///
    /// 1. **handshake give-up** — [`expire_pendings`](Self::expire_pendings)
    /// 2. **intro expiry** — §6.3 rule 4
    /// 3. **guard-orphan aging** — §17.1 mitigation (ii)
    /// 4. **retransmit** — [`retransmit_pendings`](Self::retransmit_pendings)
    ///
    /// A KEM endpoint has two more families, each with a step between (2)
    /// and (3): ruling 289's message-1 partials, whose age-out runs as step
    /// **(2a)**, and ruling 296's unconfirmed responder sessions, whose reap
    /// runs as step **(2b)**, after (2a). Ruling 76's list names neither:
    /// the §16.5 amendment that would, and with it each step's rank, is
    /// proposed, not ratified. Neither rank changes an outcome. Step (2a)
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
    /// emission.** Give-up beating a same-instant retransmit — the one pair
    /// §16.5 ordered before ruling 76 — is an instance of it, not a special
    /// case, which is why the give-up sweep is now a phase of its own
    /// rather than an arm inside the retransmit loop. §16.4 makes generation
    /// order normative, so an unordered pair here would make that claim
    /// hollow exactly where two timers collide.
    ///
    /// Ruling 73 removed the one interaction that made (1) versus (3)
    /// contentious: a give-up releases its pin, and orphan aging now runs
    /// from that release, so step (3) grants the entry a **fresh** window
    /// instead of finding an expired one.
    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        // (1) Terminal, and it removes state before anything else emits.
        self.expire_pendings(now);

        // (2) §6.3 rule 4: silent eviction, emitting nothing — but a
        // consumed chain's provisional guard write must still be reverted,
        // or a real peer is left blocked by a record they never got to use.
        // Before (3), because it releases guard pins that (3) then ages.
        for expired in self.intros.expire(now) {
            self.release_removed_chain(now, expired);
        }

        // (2a) KEM endpoints only: every message-1 partial whose first
        // fragment arrived `FRAG_PARTIAL_TTL` ago is removed, emitting
        // nothing (ruling 289 item 10). No other step reads the table.
        self.frags.expire(now);

        // (2b) KEM endpoints only: ruling 296's reap of unconfirmed
        // responder sessions (slice S5; SPEC.md does not rank this step
        // yet). Silent: it removes state, drops each session's route, sends
        // nothing.
        self.reap_unconfirmed(now);

        // (3) §17.1 mitigation (ii).
        self.guard.age_orphans(now);

        // (4) Routine, and the only step of the four that transmits.
        self.retransmit_pendings(now);
    }

    /// §16.5 step (1): the handshake give-up, which is terminal.
    ///
    /// Runs as a complete phase before any retransmit is built, so a
    /// give-up cannot be interleaved behind another pending's routine
    /// send (ruling 76).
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
            // Ruling 72: a train that never got one msg1 onto the wire
            // failed *locally* — there is no peer to have timed out. A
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

    /// §16.5 step (4): the routine retransmit.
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
    // §16.4 — connection events
    // ═══════════════════════════════════════════════════════════════════

    /// §16.4's `handle_connection_event`.
    ///
    /// `Retired` is a MUST on teardown: it drops the index route **and**
    /// releases the guard-entry pin, and without it both leak for the
    /// endpoint's life.
    ///
    /// It is also **S29's cancellation path**. §16.4 lists no cancel verb,
    /// and `Retired`'s documented effects are exactly cancellation's, so
    /// the shell reaches for this rather than for something invented:
    /// dropping a `Connecting` retires the connection, which here stops the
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
                // Ruling 73: this is the release that starts the orphan
                // clock — and ruling 80 is why this verb has a `now` to
                // stamp it with. §16.4's own invariant already required
                // one: this is a mutating call.
                if self.drop_pending(now, id).is_none()
                    && let Some((key, entry)) = self.statics.remove_by_connection(id)
                {
                    // §17.1's extension, dated from this connection's death
                    // — the instant the bullet names. Armed before the
                    // release, for the reason `drop_pending` states.
                    if entry.guard_exempt {
                        self.extend_guard_exemption(now, &key);
                    }
                    // A live connection is a key-holder pin (ruling 77):
                    // reaching it took the peer's key, and this release is
                    // the one ruling 73's security argument is about.
                    self.guard.unpin(&key, guard::PinKind::KeyHolder, now);
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Shared teardown
    // ═══════════════════════════════════════════════════════════════════

    /// Undo §17.1's provisional write and release the mid-state pin.
    ///
    /// Every path that ends a chain **without** accepting it runs this:
    /// `reject()`, expiry, eviction, a failed `authenticate()`, and an
    /// `accept()` that returns `Stale`. Mitigation (i) is explicit that the
    /// revert applies to all of them.
    ///
    /// **The pin is released first, and the order is load-bearing.** A
    /// chain that authenticated a static nobody had recorded before *both*
    /// created the entry and pinned it, so reverting first would find the
    /// chain's own pin still held, decline to remove the entry it had just
    /// created, and leave precisely the orphan mitigation (i) exists to
    /// prevent — silently, and only for the authenticate-then-reject path
    /// that is the whole point of the mitigation.
    ///
    /// **[Contract G3]** Under the guard's committed-plus-outstanding
    /// shape (PROVISIONAL Q12(a)) this order stops being load-bearing —
    /// `revert` itself removes an entry left with nothing in it — and is
    /// kept anyway.
    fn release_chain_guard_state(
        &mut self,
        now: Instant,
        record: Option<guard::ProvisionalRecord>,
        pin: Option<guard::ChainPin>,
    ) {
        if let Some(pin) = pin {
            // Ruling 77: the kind travels on the pin. A chain refused at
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
    /// it so the entry is dropped holding no provisional record (contract
    /// G2's debug assertion at every chain-removal site).
    fn release_removed_chain(&mut self, now: Instant, mut entry: IntroEntry<I>) {
        let record = entry.guard_record.take();
        let pin = entry.guard_pin.take();
        self.release_chain_guard_state(now, record, pin);
        debug_assert!(
            entry.guard_settled(),
            "contract G2: a removed chain's provisional record is committed or reverted"
        );
    }

    /// **[RATIFIED 2026/08/18 — ruling 261]** Dispose of an entry §6.3's
    /// caps displaced: trace it under §18.2's `slither::policy`, then
    /// release whatever endpoint state it held.
    ///
    /// # Why the trace, when the error already says `Evicted`
    ///
    /// The two answer different people and only one of them is
    /// unconditional. `IntroError::Evicted` reaches the **application**, and
    /// only if an application happens to hold that `Intro` and happens to
    /// call a staged verb on it — most evictions are of chains nobody ever
    /// asks about, and those were, before this, invisible twice over:
    /// mislabelled in the one error that could surface and unrecorded
    /// everywhere. This event is the **operator's**, it fires on every
    /// eviction, and a *rate* of it is the thing worth alerting on: it says
    /// the endpoint is at its intro-queue cap, which is a fact about load
    /// and the single most useful thing to know during a flood.
    ///
    /// # Not §6.3's "silent"
    ///
    /// §6.3 makes **expiry** silent — *"Expiry is silent eviction at
    /// `INTRO_TTL`"* — and says nothing of the kind about overflow. The
    /// distinction is exactly the one ruling 261 is about, so the trace
    /// lives here, on the overflow path, and `IntroQueue::expire` keeps its
    /// *"Emits nothing"*.
    ///
    /// This extends §18.2's `slither::policy` row, which today lists guard
    /// rejections, tie-break outcomes and the probe's three events;
    /// eviction is an internal admission outcome of the same kind, but the
    /// row does not name it and **the row has to say so** — a §18.2 list is
    /// read as exhaustive (working rule 8). No target is renamed or dropped,
    /// which is the operation §18.2 calls a protocol revision.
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
