//! The first-contact responder core: one window, from its opening to its
//! end (`docs/spec/16-first-contact.md` FX-7).
//!
//! [`FxResponder`] is a sans-io state machine. `now` is an argument of every
//! mutating call, nothing here reads a clock, and every such call is
//! followed by draining [`FxResponder::poll_output`] to the terminal
//! [`FxOutput::Timeout`].
//!
//! # The window
//!
//! The window is **open** until it is **spent** (FX-7(6)) or **ended**. While
//! it is open, each message 1 the responder answers creates an attempt
//! (FX-7(2)(5)), which is half-open until its half-open deadline passes
//! (FX-7(3)), dead after that, or accepted when its message 3 spends the
//! window (FX-7(5)(2)). Once spent, the window waits for the confirmation
//! (FX-7(8)) and answers copies of the accepted message 3 with the stored
//! message 4 (FX-7(7)). It ends "connected", "expired", "unconfirmed" or
//! closed (FX-7(14)), and erases what it holds when it ends (FX-12(1)).
//!
//! # Deadlines
//!
//! Every entry point first applies the deadlines that are due at `now`
//! (FX-11(5): a deadline `T` has passed at every `now >= T`), in this order:
//! the window's deadline `D` (open window only), the half-open deadlines,
//! the confirmation deadline, then partial expiry. A message that completes
//! inside a call is read in that call, so a read is never cut short by a
//! deadline (FX-11(6)).
//!
//! # Where secrets live
//!
//! The first-contact secret and the mac1 key are boxed once, when the core
//! receives or derives them, and never moved out of their box; erasing one
//! is `Option::take` and a drop, which overwrites it. The attempts are held
//! in a collection created with room for `FX_ATTEMPTS` (8), so an attempt's
//! Noise state is never moved by a reallocation.
//!
//! # The provider
//!
//! Each attempt's handshake state is built over an empty
//! [`DeferredProvider`]: message 1 is read with the cell empty, so a message
//! 1 that fails costs no open of the identity, and the identity's provider
//! fills the cell only after the message has opened and taken its token
//! (FX-7(2)(3)-(5)). The core keeps no handle on the cell past that one
//! step: the state holds the only one, and it goes with the state.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use hiss::noise::HandshakeError;
use hiss::provider::KemProvider;
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{End, EndReport, FxOutput, ResponderEnd, conn_seed, datagram_total, draw_index};
use crate::config::Config;
use crate::constants::first_contact as fx;
use crate::core::connection::Connection;
use crate::core::connection::session::Session;
use crate::core::endpoint::bucket::IntroBucket;
use crate::core::endpoint::frag_table::FragTable;
use crate::core::{Deadline, EstablishedSession, Transmit};
use crate::first_contact::{DeferredProvider, FirstContactSteps};
use crate::identity::Identity;
use crate::packet::first_contact::{
    FxContext, FxInbound, FxKind, FxRole, classify_fx, frame_fx, fx_frag_len,
};
use crate::packet::mac::FxMac1Key;
use crate::packet::{Channel, Inbound, SessionKeys, frag_count};

/// `now + ms`, without overflow: an unrepresentable instant is never due.
fn after_ms(now: Instant, ms: u64) -> Deadline {
    Deadline::after(now, Duration::from_millis(ms))
}

/// The fragment count of a `kind` message on its suite, or 0 when the count
/// is outside 1 to 8. A table built with 0 completes nothing, so a suite
/// whose message could not be framed drops every such message rather than
/// panicking (unreachable for a suite `first_contact_channel!` declares).
fn table_count(kind: FxKind, msg_len: usize) -> usize {
    if fx_frag_len(msg_len, kind.overhead(), 0).is_some() {
        frag_count(msg_len, kind.overhead())
    } else {
        0
    }
}

/// Whether a handshake error is the responder's own fault: its provider
/// failed (FX-7(15)). Every other error is a failure of the bytes read.
fn is_local(error: &HandshakeError) -> bool {
    matches!(error, HandshakeError::Crypto(_))
}

/// Logs a local failure (FX-7(15)) on `slither::io`, distinctly from a
/// failure of the peer's bytes, with the step that failed.
fn trace_local_failure(step: &'static str, error: &dyn std::fmt::Display) {
    tracing::warn!(
        target: "slither::io",
        event = "first_contact_local_failure",
        step,
        %error,
        "a first-contact responder step failed on its own key, key store or \
         random generator; the message or the attempt is dropped"
    );
}

/// The state of one attempt (FX-7, the attempt definition).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptState {
    /// Answered, its half-open deadline not passed (FX-7(3)).
    HalfOpen,
    /// Its half-open deadline passed, or its message 3 or message 4 failed:
    /// only its message 1, `i` and `r` remain (FX-7(3), FX-7(5)(1)).
    Dead,
    /// The attempt whose message 3 spent the window (FX-7(6)).
    Accepted,
}

/// The responder's record of one answered message 1 (FX-7). `N` is the
/// suite's handshake state after message 2.
struct Attempt<N> {
    /// The reassembled message 1, compared byte for byte by the duplicate
    /// rule (FX-7(2)(1)).
    msg1: Vec<u8>,
    /// The initiator's index, message 1's `sender_index` (FX-4(1)).
    i: u32,
    /// Our index for this attempt, distinct from every other `r` of the
    /// window (FX-7(2)(5)).
    r: u32,
    /// Message 1's source address (FX-9(5)).
    msg1_src: SocketAddr,
    /// The message 2 datagrams, written once and resent byte for byte;
    /// `None` once the attempt is dead or accepted.
    msg2_dgrams: Option<Vec<Vec<u8>>>,
    /// Duplicate answers sent so far, at most `FX_DUPLICATE_ANSWERS`.
    dup_count: usize,
    /// The Noise state waiting for message 3; `None` once the attempt is
    /// dead or its message 3 is being read.
    noise: Option<N>,
    /// When the attempt dies unless a message 2 is sent again (FX-7(3)).
    half_open_until: Deadline,
    /// This attempt's message-3 partials, keyed (source address, `r`)
    /// (FX-7(4)); `None` once the attempt is dead.
    msg3_table: Option<FragTable>,
    /// Half-open, dead or accepted.
    state: AttemptState,
}

impl<N> Attempt<N> {
    /// The attempt dies (FX-7(3)): its Noise state is erased and its
    /// message 2 and message-3 partials discarded; its message 1, `i` and
    /// `r` stay, and it still counts toward the attempt cap.
    fn die(&mut self) {
        // Assigned rather than taken: the state is dropped where it lies,
        // so its own erasure overwrites the bytes in this slot.
        self.noise = None;
        self.msg2_dgrams = None;
        self.msg3_table = None;
        self.state = AttemptState::Dead;
    }
}

/// What a spent window holds (FX-7(6)).
struct Spent<F: SessionKeys> {
    /// The unconfirmed session, until the confirmation hands it to the
    /// connection (FX-7(8)) or the window ends.
    session: Option<Session<F>>,
    /// The initiator's static key as message 3 claimed it, reported at the
    /// confirmation (FX-9(2)).
    claimed: Option<F::RemoteStatic>,
    /// The accepted message 3, compared byte for byte (FX-7(7)).
    msg3: Vec<u8>,
    /// The accepted message 3's source address (FX-9(5)).
    msg3_src: SocketAddr,
    /// The message 4 datagrams, written once (FX-7(5)(2)).
    msg4_dgrams: Vec<Vec<u8>>,
    /// `FX_CONFIRM_LIFETIME_MS` after the send of message 4 (FX-7(6)).
    confirm_until: Deadline,
}

/// The window's state (FX-7).
enum Window<F: SessionKeys> {
    /// Answering message 1s and reading message 3s.
    Open,
    /// Message 4 is sent; waiting for the confirmation.
    Spent(Box<Spent<F>>),
    /// Finished; its report went out as `FxOutput::Ended`.
    Ended,
}

/// One first-contact fragment, as the gate decoded it.
struct Fragment<'a> {
    src: SocketAddr,
    sender_index: u32,
    receiver_index: u32,
    frag_index: u8,
    chunk: &'a [u8],
    preimage: &'a [u8],
    mac1: &'a [u8],
}

/// The responder's handshake state after message 2, for suite `F` and
/// identity `J`.
type Answered<F, J> =
    <F as FirstContactSteps<DeferredProvider<<J as Identity>::Provider>>>::ResponderAnswered;

/// The first-contact responder: one window (FX-7).
///
/// `F` is the first-contact suite and `J` the endpoint's identity; the two
/// are tied by the parameter set only (FX-10(1)).
pub(crate) struct FxResponder<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// The static key's holder, opened once per answered message 1, at
    /// FX-7(2)(5).
    identity: J,
    /// The first-contact secret, until the spend or the end (FX-12(1)).
    secret: Option<Box<Psk>>,
    /// The mac1 key derived from the secret, until the end (FX-6, FX-12(1)).
    mac1_key: Option<Box<FxMac1Key>>,
    /// The handshake's prologue (FX-2(4)).
    prologue: Vec<u8>,
    /// The window's deadline `D` (FX-7, FX-11(3)).
    deadline: Deadline,
    /// The configuration the connection is born with.
    config: Config,
    /// The rekey epoch the session's halves are split with.
    epoch: NonZeroU64,
    /// Draws `r` and the connection's seed.
    rng: ChaCha20Rng,
    /// The message-1 token bucket (FX-7(2)(4)).
    bucket: IntroBucket,
    /// Message 3's fragment count, for each attempt's table.
    msg3_count: usize,
    /// Message-1 partials (FX-7(1)); `None` once the window is spent or ends.
    msg1_table: Option<FragTable>,
    /// Every attempt of the window, dead ones included (FX-7(2)(2)).
    attempts: Vec<Attempt<Answered<F, J>>>,
    /// Failed message 1s remembered at FX-7(2)(3), at most `FX_ATTEMPTS`.
    failed: Vec<Vec<u8>>,
    /// Whether this window has logged its one warning (FX-7(13)).
    warned: bool,
    /// Open, spent or ended.
    window: Window<F>,
    /// The drain.
    out: VecDeque<FxOutput<F>>,
    /// mac1 verifications made by this core.
    #[cfg(test)]
    mac1_verifications: u64,
}

impl<F, J> FxResponder<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// [`new_boxed`](Self::new_boxed) over a secret given by value, for the
    /// tests only: everything else opens a window with `new_boxed`, so a
    /// secret never leaves the box it arrived in.
    #[cfg(test)]
    pub(crate) fn new(
        now: Instant,
        identity: J,
        secret: Psk,
        context: FxContext,
        open_for: Duration,
        config: &Config,
        seed: [u8; 32],
    ) -> Self {
        Self::new_boxed(
            now,
            identity,
            Box::new(secret),
            context,
            open_for,
            config,
            seed,
        )
    }

    /// Open a window at `now` with deadline `D = now + open_for` (FX-7).
    ///
    /// The caller guarantees `open_for` is at most `FX_WINDOW_MAX_S` (120 s)
    /// (FX-11(3)) and that `context` was checked against `secret`
    /// (FX-2(3)). The mac1 key is derived here (FX-6).
    ///
    /// The secret arrives in its box: the window keeps that box, and the
    /// secret's bytes are not moved again.
    pub(crate) fn new_boxed(
        now: Instant,
        identity: J,
        secret: Box<Psk>,
        context: FxContext,
        open_for: Duration,
        config: &Config,
        seed: [u8; 32],
    ) -> Self {
        debug_assert!(
            open_for <= Duration::from_secs(fx::FX_WINDOW_MAX_S),
            "FX-11(3): a window's deadline is at most FX_WINDOW_MAX_S after its opening"
        );
        let mac1_key = Box::new(FxMac1Key::derive(&secret));
        let msg1_count = table_count(FxKind::Fx1, F::MSG1_LEN);
        Self {
            identity,
            secret: Some(secret),
            mac1_key: Some(mac1_key),
            prologue: context.prologue(),
            deadline: Deadline::after(now, open_for),
            config: config.clone(),
            epoch: config.epoch_size(),
            rng: ChaCha20Rng::from_seed(seed),
            bucket: IntroBucket::new(now, config.intro_rate(), config.intro_burst()),
            msg3_count: table_count(FxKind::Fx3, F::MSG3_LEN),
            msg1_table: Some(FragTable::new(fx::FX_PARTIALS_CAP, F::MSG1_LEN, msg1_count)),
            attempts: Vec::with_capacity(fx::FX_ATTEMPTS),
            failed: Vec::with_capacity(fx::FX_ATTEMPTS),
            warned: false,
            window: Window::Open,
            out: VecDeque::new(),
            #[cfg(test)]
            mac1_verifications: 0,
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Entry points
    // ═══════════════════════════════════════════════════════════════════

    /// One received datagram, after the due deadlines (FX-7's arrival
    /// table).
    ///
    /// An ended window does no work at all, not even mac1 (FX-7(12)): a Data
    /// packet is then the driver's to route to the connection. Otherwise
    /// the datagram passes the first-contact gate (FX-4(4)) or is dropped.
    pub(crate) fn handle_datagram(&mut self, now: Instant, src: SocketAddr, dgram: &[u8]) {
        self.apply_deadlines(now);
        if self.is_ended() {
            return;
        }
        let Some(inbound) = classify_fx::<F>(FxRole::Responder, dgram) else {
            return;
        };
        match inbound {
            FxInbound::Fx1 {
                header,
                chunk,
                preimage,
                mac1,
            } => self.on_fx1(
                now,
                &Fragment {
                    src,
                    sender_index: header.sender_index,
                    receiver_index: 0,
                    frag_index: header.frag_index,
                    chunk,
                    preimage,
                    mac1,
                },
            ),
            FxInbound::Fx3 {
                header,
                chunk,
                preimage,
                mac1,
            } => self.on_fx3(
                now,
                &Fragment {
                    src,
                    sender_index: header.sender_index,
                    receiver_index: header.receiver_index,
                    frag_index: header.frag_index,
                    chunk,
                    preimage,
                    mac1,
                },
            ),
            FxInbound::Data(Inbound::Data {
                header,
                ad,
                ciphertext,
            }) => self.on_data(
                now,
                src,
                header.receiver_index,
                header.counter,
                ad,
                ciphertext,
                dgram,
            ),
            // A responder's gate admits no other type (FX-4(4)).
            _ => {}
        }
    }

    /// The clock reached `now`: apply every due deadline (FX-7(3), (9),
    /// (10); FX-7(1) and (4) for partials).
    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.apply_deadlines(now);
    }

    /// The application closes the window: it ends at once, silently
    /// (FX-7(11)). A window already ended, or ended by a deadline due at
    /// `now`, keeps the end it had.
    pub(crate) fn close(&mut self, now: Instant) {
        self.apply_deadlines(now);
        self.end(ResponderEnd::Closed, true);
    }

    /// The next item of the drain; [`FxOutput::Timeout`] carrying
    /// [`next_deadline`](Self::next_deadline) once it is empty.
    pub(crate) fn poll_output(&mut self) -> FxOutput<F> {
        self.out
            .pop_front()
            .unwrap_or_else(|| FxOutput::Timeout(self.next_deadline()))
    }

    /// The earliest armed deadline: `D` while the window is open, each
    /// half-open attempt's deadline, the confirmation deadline while it is
    /// spent, and the earliest partial expiry. `None` once it has ended.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadlines: Vec<Option<Instant>> = Vec::new();
        match &self.window {
            Window::Ended => return None,
            Window::Open => deadlines.push(self.deadline.as_instant()),
            Window::Spent(spent) => deadlines.push(spent.confirm_until.as_instant()),
        }
        for attempt in &self.attempts {
            if attempt.state == AttemptState::HalfOpen {
                deadlines.push(attempt.half_open_until.as_instant());
            }
            if let Some(table) = &attempt.msg3_table {
                deadlines.push(table.next_deadline());
            }
        }
        if let Some(table) = &self.msg1_table {
            deadlines.push(table.next_deadline());
        }
        deadlines.into_iter().flatten().min()
    }

    /// Whether the window has ended (FX-7(14)).
    pub(crate) fn is_ended(&self) -> bool {
        matches!(self.window, Window::Ended)
    }

    /// Whether the window is spent and not yet ended: message 4 is sent and
    /// the confirmation has not arrived (FX-7(8), FX-7(9)).
    pub(crate) fn is_spent(&self) -> bool {
        matches!(self.window, Window::Spent(_))
    }

    // ═══════════════════════════════════════════════════════════════════
    // Deadlines
    // ═══════════════════════════════════════════════════════════════════

    /// Apply every deadline due at `now` (FX-11(5)), in order: `D` in an
    /// open window (FX-7(10)), the half-open deadlines (FX-7(3)), the
    /// confirmation deadline (FX-7(9)), partial expiry (FX-7(1), (4)).
    fn apply_deadlines(&mut self, now: Instant) {
        match &self.window {
            Window::Ended => return,
            // FX-7(10): `D` ends an open window with nothing spent. In a
            // spent window it changes nothing.
            Window::Open if self.deadline.is_due(now) => {
                self.end(ResponderEnd::Expired, false);
                return;
            }
            _ => {}
        }

        // FX-7(3): an attempt whose half-open deadline passed is dead.
        for attempt in &mut self.attempts {
            if attempt.state == AttemptState::HalfOpen && attempt.half_open_until.is_due(now) {
                attempt.die();
            }
        }

        // FX-7(9): the confirmation lapsed; the window ends, spent, and
        // nothing is sent.
        if let Window::Spent(spent) = &self.window
            && spent.confirm_until.is_due(now)
        {
            self.end(ResponderEnd::Unconfirmed, false);
            return;
        }

        // FX-7(1), (4): partials age out.
        if let Some(table) = &mut self.msg1_table {
            table.expire(now);
        }
        for attempt in &mut self.attempts {
            if let Some(table) = &mut attempt.msg3_table {
                table.expire(now);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // mac1
    // ═══════════════════════════════════════════════════════════════════

    /// FX-6(4): verify the fragment's mac1 under the window's key, before
    /// it is buffered, charged, answered or read. `false` without a key.
    fn mac1_ok(&mut self, preimage: &[u8], mac1: &[u8]) -> bool {
        let Some(key) = self.mac1_key.as_deref() else {
            return false;
        };
        #[cfg(test)]
        {
            self.mac1_verifications = self.mac1_verifications.saturating_add(1);
        }
        key.verify(preimage, mac1)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Message 1 (FX-7(1), FX-7(2))
    // ═══════════════════════════════════════════════════════════════════

    /// An `FX1_FRAG`: open window only, then mac1, then message-1
    /// reassembly grouped by (source address, `sender_index`) (FX-7(1)).
    /// A spent window drops it without mac1 work (FX-7's arrival table).
    fn on_fx1(&mut self, now: Instant, frag: &Fragment<'_>) {
        if !matches!(self.window, Window::Open) {
            return;
        }
        if !self.mac1_ok(frag.preimage, frag.mac1) {
            return;
        }
        let Some(table) = self.msg1_table.as_mut() else {
            return;
        };
        let Some(msg1) = table.accept(
            now,
            frag.src,
            frag.sender_index,
            frag.frag_index,
            frag.chunk,
        ) else {
            return;
        };
        self.on_msg1(now, frag.src, frag.sender_index, msg1);
    }

    /// `FX_HALF_OPEN_MS` before `D` or earlier: whether a message 2 may be
    /// sent at `now` (FX-7(2)(1), (2)).
    fn answers_by_deadline(&self, now: Instant) -> bool {
        after_ms(now, fx::FX_HALF_OPEN_MS) <= self.deadline
    }

    /// The half-open deadline of a message 2 sent at `now`: `FX_HALF_OPEN_MS`
    /// later, and never later than `D` (FX-7(3)).
    fn half_open_from(&self, now: Instant) -> Deadline {
        after_ms(now, fx::FX_HALF_OPEN_MS).min(self.deadline)
    }

    /// A complete message 1 `msg1` from `src` with sender index `i`, in an
    /// open window: FX-7(2)'s five steps in order, stopping at the first
    /// that drops it. Steps 3 to 5 run in this one call (FX-7(2): one
    /// indivisible step).
    fn on_msg1(&mut self, now: Instant, src: SocketAddr, i: u32, msg1: Vec<u8>) {
        // FX-7(2)(1): duplicate. No AEAD, no token, no KEM operation, no
        // new attempt, whatever happens below.
        let answers = self.answers_by_deadline(now);
        let half_open_until = self.half_open_from(now);
        if let Some(attempt) = self.attempts.iter_mut().find(|a| a.msg1 == msg1) {
            if attempt.state == AttemptState::HalfOpen
                && attempt.dup_count < fx::FX_DUPLICATE_ANSWERS
                && answers
                && let Some(dgrams) = &attempt.msg2_dgrams
            {
                for data in dgrams {
                    self.out.push_back(FxOutput::Transmit(Transmit {
                        to: src,
                        data: data.clone(),
                    }));
                }
                attempt.dup_count = attempt.dup_count.saturating_add(1);
                attempt.half_open_until = half_open_until;
            }
            return;
        }
        if self.failed.contains(&msg1) {
            return;
        }

        // FX-7(2)(2): the attempt cap, dead attempts included and never
        // refunded (FX-11(1)), and the deadline.
        if self.attempts.len() >= fx::FX_ATTEMPTS || !answers {
            return;
        }

        // FX-7(2)(3): the AEAD. Key validation and the payload open, with
        // the provider cell still empty: no identity open, no KEM operation.
        let Some(secret) = self.secret.as_deref() else {
            return;
        };
        let cell = DeferredProvider::<J::Provider>::empty();
        let state = F::responder(cell.clone(), &self.prologue);
        let read = match F::read_msg1(state, &msg1, secret) {
            Ok(read) => read,
            Err(error) => {
                // Every error here is a rejection of the bytes: with the cell
                // still empty no provider call is made, so none is local.
                self.on_msg1_rejected(src, msg1, &error);
                return;
            }
        };

        // FX-7(2)(4): the rate limit, charged only to a message 1 that
        // opened. A drop here is not remembered, so a copy is processed
        // afresh.
        if !self.bucket.try_take(now) {
            return;
        }

        // FX-7(2)(5): the answer. A failure here is local (FX-7(15)): the
        // message is dropped, not remembered, and the token stays spent.
        let (provider, static_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                trace_local_failure("open", &error);
                return;
            }
        };
        cell.fill(provider);
        drop(cell);
        let r = draw_index(&mut self.rng, |c| self.attempts.iter().any(|a| a.r == c));
        let (msg2, answered) = match F::write_msg2(read, static_key) {
            Ok(written) => written,
            Err(error) => {
                trace_local_failure("write_msg2", &error);
                return;
            }
        };
        let Some(key) = self.mac1_key.as_deref() else {
            return;
        };
        let Some(dgrams) = frame_fx(FxKind::Fx2, r, i, &msg2, F::MSG2_LEN, key) else {
            trace_local_failure("frame_msg2", &"message 2 could not be framed");
            return;
        };
        for data in &dgrams {
            self.out.push_back(FxOutput::Transmit(Transmit {
                to: src,
                data: data.clone(),
            }));
        }
        // The cap was checked above, so this never grows the collection
        // past the room it was created with.
        self.attempts.push(Attempt {
            msg1,
            i,
            r,
            msg1_src: src,
            msg2_dgrams: Some(dgrams),
            dup_count: 0,
            noise: Some(answered),
            half_open_until,
            msg3_table: Some(FragTable::new(
                fx::FX_PARTIALS_CAP,
                F::MSG3_LEN,
                self.msg3_count,
            )),
            state: AttemptState::HalfOpen,
        });
    }

    /// FX-7(2)(3) failed: drop `msg1`, remember it while fewer than
    /// `FX_ATTEMPTS` are remembered, and log at most one warning per window
    /// (FX-7(13)).
    fn on_msg1_rejected(&mut self, src: SocketAddr, msg1: Vec<u8>, error: &HandshakeError) {
        if self.failed.len() < fx::FX_ATTEMPTS {
            self.failed.push(msg1);
        }
        if !self.warned {
            self.warned = true;
            tracing::warn!(
                target: "slither::policy",
                event = "first_contact_msg1_rejected",
                %src,
                %error,
                "a first-contact message 1 passed mac1 and failed to open: its sender holds \
                 the secret but may use another context or suite; logged once per window"
            );
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Message 3 (FX-7(4), (5), (6), (7))
    // ═══════════════════════════════════════════════════════════════════

    /// An `FX3_FRAG`. Considered only if its `receiver_index` is the `r` of
    /// a half-open attempt (open window) or of the accepted attempt (spent
    /// window) and its `sender_index` is that attempt's `i`; then mac1, then
    /// that attempt's reassembly, grouped by (source address,
    /// `receiver_index`) (FX-7(4)).
    fn on_fx3(&mut self, now: Instant, frag: &Fragment<'_>) {
        let wanted = match self.window {
            Window::Open => AttemptState::HalfOpen,
            Window::Spent(_) => AttemptState::Accepted,
            Window::Ended => return,
        };
        let Some(pos) = self.attempts.iter().position(|a| {
            a.state == wanted && a.r == frag.receiver_index && a.i == frag.sender_index
        }) else {
            return;
        };
        if !self.mac1_ok(frag.preimage, frag.mac1) {
            return;
        }
        let Some(table) = self
            .attempts
            .get_mut(pos)
            .and_then(|a| a.msg3_table.as_mut())
        else {
            return;
        };
        let Some(msg3) = table.accept(
            now,
            frag.src,
            frag.receiver_index,
            frag.frag_index,
            frag.chunk,
        ) else {
            return;
        };
        match wanted {
            AttemptState::HalfOpen => self.on_msg3(now, frag.src, pos, msg3),
            _ => self.on_msg3_spent(frag.src, &msg3),
        }
    }

    /// FX-7(5): a complete message 3 from `src` for the half-open attempt at
    /// `pos`, read to the end in this call (FX-11(6)). A failure makes the
    /// attempt dead and leaves the window open (FX-7(5)(1), FX-7(15)); a
    /// success writes message 4 once and spends the window in the same step
    /// (FX-7(5)(2)).
    fn on_msg3(&mut self, now: Instant, src: SocketAddr, pos: usize, msg3: Vec<u8>) {
        let Some(attempt) = self.attempts.get_mut(pos) else {
            return;
        };
        let (i, r) = (attempt.i, attempt.r);
        let Some(noise) = attempt.noise.take() else {
            attempt.die();
            return;
        };
        let (claimed, proving) = match F::read_msg3(noise, &msg3) {
            Ok(read) => read,
            Err(error) => {
                if is_local(&error) {
                    trace_local_failure("read_msg3", &error);
                }
                attempt.die();
                return;
            }
        };
        let (msg4, seal, open) = match F::write_msg4(proving, self.epoch) {
            Ok(written) => written,
            Err(error) => {
                if is_local(&error) {
                    trace_local_failure("write_msg4", &error);
                }
                attempt.die();
                return;
            }
        };
        let framed = self
            .mac1_key
            .as_deref()
            .and_then(|key| frame_fx(FxKind::Fx4, r, i, &msg4, F::MSG4_LEN, key));
        let Some(msg4_dgrams) = framed else {
            trace_local_failure("frame_msg4", &"message 4 could not be framed");
            if let Some(attempt) = self.attempts.get_mut(pos) {
                attempt.die();
            }
            return;
        };
        let session = Session::install(
            now,
            EstablishedSession {
                seal,
                open,
                our_index: r,
                peer_index: i,
                anchor: src,
            },
        );
        self.spend(now, src, r, msg3, claimed, session, msg4_dgrams);
    }

    /// FX-7(6): the spend. Message 4 goes to message 3's source; message 4's
    /// datagrams and message 3's bytes are stored; the accepted attempt
    /// keeps its message 1, `i`, `r`, message 1's source and its message-3
    /// table (for FX-7(7)); every other attempt, every remembered failed
    /// message 1 and every message-1 partial are discarded; the secret is
    /// erased (FX-12(1)); the session is held unconfirmed until
    /// `FX_CONFIRM_LIFETIME_MS` after this send.
    #[allow(clippy::too_many_arguments)]
    fn spend(
        &mut self,
        now: Instant,
        src: SocketAddr,
        r: u32,
        msg3: Vec<u8>,
        claimed: F::RemoteStatic,
        session: Session<F>,
        msg4_dgrams: Vec<Vec<u8>>,
    ) {
        for data in &msg4_dgrams {
            self.out.push_back(FxOutput::Transmit(Transmit {
                to: src,
                data: data.clone(),
            }));
        }
        self.attempts.retain(|a| a.r == r);
        for attempt in &mut self.attempts {
            attempt.noise = None;
            attempt.msg2_dgrams = None;
            attempt.state = AttemptState::Accepted;
        }
        self.failed.clear();
        self.msg1_table = None;
        drop(self.secret.take());
        self.window = Window::Spent(Box::new(Spent {
            session: Some(session),
            claimed: Some(claimed),
            msg3,
            msg3_src: src,
            msg4_dgrams,
            confirm_until: after_ms(now, fx::FX_CONFIRM_LIFETIME_MS),
        }));
    }

    /// FX-7(7): a complete message 3 in a spent window. One byte-identical
    /// to the stored message 3 is answered with the stored message 4
    /// datagrams, byte for byte, at its own source; any other is dropped.
    /// No count bounds these answers, and message 4 is never rewritten.
    fn on_msg3_spent(&mut self, src: SocketAddr, msg3: &[u8]) {
        let Window::Spent(spent) = &self.window else {
            return;
        };
        if spent.msg3 != msg3 {
            return;
        }
        for data in &spent.msg4_dgrams {
            self.out.push_back(FxOutput::Transmit(Transmit {
                to: src,
                data: data.clone(),
            }));
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Confirmation (FX-7(8))
    // ═══════════════════════════════════════════════════════════════════

    /// A Data packet. Only in a spent window, and only with `receiver_index`
    /// `r` of the accepted attempt: the first that opens and is fresh
    /// confirms the session; any other is dropped, changing nothing
    /// (FX-7(8)). Every other Data packet is dropped.
    ///
    /// On confirmation the connection is born established, responder role,
    /// anchored at the confirming packet's source, unvalidated, with
    /// FX-9(5)'s starting counts, and the confirming packet is its first
    /// received packet; then the window ends "connected".
    #[allow(clippy::too_many_arguments)]
    fn on_data(
        &mut self,
        now: Instant,
        src: SocketAddr,
        receiver_index: u32,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        dgram: &[u8],
    ) {
        let Window::Spent(spent) = &mut self.window else {
            return;
        };
        let Some(session) = spent.session.as_mut() else {
            return;
        };
        if session.established().our_index != receiver_index {
            return;
        }
        let mut scratch = Vec::new();
        if session
            .open(now, counter, ad, ciphertext, &mut scratch)
            .is_none()
        {
            return;
        }
        let (Some(session), Some(claimed)) = (spent.session.take(), spent.claimed.take()) else {
            return;
        };
        let msg3_src = spent.msg3_src;
        let msg1_src = self
            .attempts
            .iter()
            .find(|a| a.state == AttemptState::Accepted)
            .map(|a| a.msg1_src);

        // FX-9(5): message 1 and message 3 credited, message 2 and message
        // 4 charged, each fragment once, only when the three sources agree.
        let (recv, sent) = if msg1_src == Some(src) && msg3_src == src {
            (
                datagram_total(F::MSG1_LEN, FxKind::Fx1.overhead())
                    .saturating_add(datagram_total(F::MSG3_LEN, FxKind::Fx3.overhead())),
                datagram_total(F::MSG2_LEN, FxKind::Fx2.overhead())
                    .saturating_add(datagram_total(F::MSG4_LEN, FxKind::Fx4.overhead())),
            )
        } else {
            (0, 0)
        };
        let established = EstablishedSession {
            anchor: src,
            ..session.into_established()
        };
        let seed = conn_seed(&mut self.rng, &self.config);
        let mut born = Connection::established_kem(now, seed, established, recv, sent);
        born.handle_datagram(now, src, dgram);
        self.out.push_back(FxOutput::Connected {
            core: Box::new(born),
            remote_static: claimed,
        });
        self.end(ResponderEnd::Connected, false);
    }

    // ═══════════════════════════════════════════════════════════════════
    // The end (FX-7(14), FX-12(1))
    // ═══════════════════════════════════════════════════════════════════

    /// End the window with `end`, once, and erase what it holds
    /// (FX-12(1)): the secret, the mac1 key, every attempt with its Noise
    /// state, the unconfirmed session unless the confirmation took it, every
    /// stored message, remembered failed message 1 and partial. Nothing is
    /// sent.
    fn end(&mut self, end: ResponderEnd, cancelled: bool) {
        if self.is_ended() {
            return;
        }
        drop(self.secret.take());
        drop(self.mac1_key.take());
        self.attempts.clear();
        self.failed.clear();
        self.msg1_table = None;
        let report = EndReport {
            end: End::Responder(end),
            local: false,
            cancelled,
        };
        // Replacing a spent window drops its session and stored messages.
        self.window = Window::Ended;
        self.out.push_back(FxOutput::Ended(report));
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Test accessors
// ═══════════════════════════════════════════════════════════════════════

#[cfg(test)]
impl<F, J> FxResponder<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// Attempts recorded in this window, dead and accepted ones included.
    pub(crate) fn attempts(&self) -> usize {
        self.attempts.len()
    }

    /// Attempts that are half-open.
    pub(crate) fn half_open(&self) -> usize {
        self.count_in(AttemptState::HalfOpen)
    }

    /// Attempts that are dead.
    pub(crate) fn dead(&self) -> usize {
        self.count_in(AttemptState::Dead)
    }

    fn count_in(&self, state: AttemptState) -> usize {
        self.attempts.iter().filter(|a| a.state == state).count()
    }

    /// Failed message 1s remembered (FX-7(2)(3)).
    pub(crate) fn remembered_failed(&self) -> usize {
        self.failed.len()
    }

    /// Whether the core still holds the first-contact secret.
    pub(crate) fn holds_secret(&self) -> bool {
        self.secret.is_some()
    }

    /// Whether the core still holds the mac1 key.
    pub(crate) fn holds_mac1_key(&self) -> bool {
        self.mac1_key.is_some()
    }

    /// Whether the core holds the unconfirmed session's keys.
    pub(crate) fn holds_session_keys(&self) -> bool {
        matches!(&self.window, Window::Spent(spent) if spent.session.is_some())
    }

    /// Message-1 partials stored now, expired ones not yet removed
    /// included.
    pub(crate) fn msg1_partials(&self) -> usize {
        self.msg1_table.as_ref().map_or(0, FragTable::len)
    }

    /// Message-3 partials stored for the attempt `r`; 0 when it has none or
    /// no attempt has that `r`.
    pub(crate) fn msg3_partials(&self, r: u32) -> usize {
        self.attempt(r)
            .and_then(|a| a.msg3_table.as_ref())
            .map_or(0, FragTable::len)
    }

    /// Duplicate answers sent for the attempt `r`; 0 when no attempt has
    /// that `r`.
    pub(crate) fn dup_count(&self, r: u32) -> usize {
        self.attempt(r).map_or(0, |a| a.dup_count)
    }

    /// Whether the attempt `r` holds a Noise state.
    pub(crate) fn attempt_holds_noise(&self, r: u32) -> bool {
        self.attempt(r).is_some_and(|a| a.noise.is_some())
    }

    /// Whether the attempt `r` holds its message 2 datagrams.
    pub(crate) fn attempt_holds_msg2(&self, r: u32) -> bool {
        self.attempt(r).is_some_and(|a| a.msg2_dgrams.is_some())
    }

    /// The `r` of every recorded attempt, in the order they were answered.
    pub(crate) fn attempt_rs(&self) -> Vec<u32> {
        self.attempts.iter().map(|a| a.r).collect()
    }

    /// mac1 verifications made by this core since it was built.
    pub(crate) fn mac1_verifications(&self) -> u64 {
        self.mac1_verifications
    }

    fn attempt(&self, r: u32) -> Option<&Attempt<Answered<F, J>>> {
        self.attempts.iter().find(|a| a.r == r)
    }
}
