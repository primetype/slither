//! The first-contact initiator core (`docs/spec/16-first-contact.md` FX-8):
//! one dial, from its first message 1 to the connection that confirms the
//! session's keys.
//!
//! [`FxInitiator`] is a sans-io state machine. `now` is an argument of every
//! mutating call, nothing here reads a clock, and every mutating call is
//! followed by draining [`FxInitiator::poll_output`] to the terminal
//! [`FxOutput::Timeout`].
//!
//! # States (FX-8)
//!
//! * **Awaiting message 2**, per attempt: message 1 sent and resent
//!   (FX-8(1), (2)); a fresh attempt replaces it at `FX_HALF_OPEN_MS`
//!   (4 000 ms) or after a failed read (FX-8(3), (5)).
//! * **Checking**: message 2 read, the responder's static key handed out as
//!   claimed ([`FxOutput::CheckKey`]); the application answers through
//!   [`FxInitiator::key_checked`] (FX-8(6)).
//! * **Awaiting message 4**: message 3 sent once and resent, the secret
//!   erased (FX-8(7)); the wait runs `FX_MSG4_WAIT_MS` (2 000 ms) from its
//!   first send and is never restarted (FX-8(8), (10)).
//! * **Confirming**: message 4 read, the keys installed into a connection
//!   ([`FxOutput::Installed`]) which sends and resends the confirmation
//!   itself; this core keeps only the `FX_CONFIRM_WAIT_MS` (6 000 ms)
//!   deadline (FX-8(13)).
//! * **Ended**, with one [`EndReport`] (FX-8(12)).
//!
//! # Order of checks
//!
//! Every mutating call but [`cancel`](FxInitiator::cancel) first applies
//! every deadline that is due at `now` (FX-11(5): a deadline `T` has passed
//! at every `now >= T`), so a message completes, and a key check answers,
//! against deadlines already applied (FX-11(6)). An arriving fragment then
//! passes the cheap checks of state and indices, then mac1 (FX-6(4)), and
//! only then reaches a reassembly table; a message is read only once it is
//! complete.
//!
//! # Erasure (FX-12(2))
//!
//! The secret and the mac1 key are each held in one box for the dial's
//! life and erased by dropping it: the secret when message 3 is sent, the
//! mac1 key when message 4 is read, both when the dial ends. An attempt's
//! Noise state, ephemeral key included, goes with the attempt; its partials
//! and stored datagrams with it. The session's keys leave in the installed
//! connection, which the driver drops on any end but "established".

use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use hiss::noise::HandshakeError;
use hiss::provider::KemProvider;
use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{End, EndReport, FxOutput, InitiatorEnd, conn_seed, draw_index};
use crate::config::Config;
use crate::constants::first_contact as fx;
use crate::core::connection::Connection;
use crate::core::endpoint::resp_frag_table::RespFragTable;
use crate::core::{Deadline, EstablishedSession, Install, Role, Transmit};
use crate::first_contact::{DeferredProvider, FirstContactSteps};
use crate::identity::{Identity, PrivateKeyOf};
use crate::packet::Channel;
use crate::packet::first_contact::{
    FxContext, FxInbound, FxKind, FxRespHeader, FxRole, classify_fx, frame_fx, fx_frag_len,
};
use crate::packet::mac::FxMac1Key;

/// The most message 1s one dial makes: the first attempt and
/// `FX_FRESH_ATTEMPTS` (3) fresh ones (FX-8(3), FX-11(2)).
const MAX_ATTEMPTS: usize = 1 + fx::FX_FRESH_ATTEMPTS;

/// The provider cell every attempt's handshake state is built over: filled
/// with the provider `Identity::open` returns at the attempt's start.
type Cell<J> = DeferredProvider<<J as Identity>::Provider>;

/// The handshake state after message 1, awaiting message 2.
type SentOf<F, J> = <F as FirstContactSteps<Cell<J>>>::InitiatorSent;
/// The handshake state after message 2, before message 3.
type CheckingOf<F, J> = <F as FirstContactSteps<Cell<J>>>::InitiatorChecking;
/// The handshake state after message 3, awaiting message 4.
type ConfirmingOf<F, J> = <F as FirstContactSteps<Cell<J>>>::InitiatorConfirming;

/// The `n`-th wait of a resend schedule (`n` from 0): `FX_RESEND_MS`
/// (250 ms) × min(2^`n`, 8), no jitter (FX-8(2)). So 250, 500, 1 000,
/// 2 000, then 2 000 ms for ever: sends at 0, 250, 750, 1 750, 3 750 ms,
/// then every 2 s.
fn resend_wait(n: u32) -> Duration {
    let factor: u64 = if n >= 3 { 8 } else { 1 << n };
    Duration::from_millis(fx::FX_RESEND_MS.saturating_mul(factor))
}

/// Whether a handshake step failed on our own provider rather than on the
/// peer's bytes: hiss reports a failed key generation, encapsulation or
/// decapsulation of this side as `Crypto` (FX-8(16)).
fn is_local(error: &HandshakeError) -> bool {
    matches!(error, HandshakeError::Crypto(_))
}

/// A reassembly table for a message of `msg_len` bytes carried in
/// `FX2_FRAG` or `FX4_FRAG` (FX-8(4), (8)); `None` for a fragment count
/// outside 1 to 8, which no suite declared by `first_contact_channel!` has.
fn reassembly(msg_len: usize) -> Option<RespFragTable> {
    fx_frag_len(msg_len, FxKind::Fx2.overhead(), 0).map(|_| RespFragTable::new(msg_len))
}

/// Log a local failure (FX-8(16)): one of our own identity, provider or
/// random generator, never a property of the peer's bytes.
fn trace_local_failure(step: &'static str, error: &dyn fmt::Display) {
    tracing::warn!(
        target: "slither::io",
        event = "first_contact_local_failure",
        step,
        %error,
        "a first-contact dial failed on its own identity or provider"
    );
}

/// One attempt awaiting message 2 (FX-8(1)-(5)).
struct Attempt<S, K> {
    /// This attempt's index `i`, distinct from every earlier one of the
    /// dial (FX-8(1)).
    i: u32,
    /// The handshake state after message 1: it holds the ephemeral key.
    noise: S,
    /// The handle to our static key, for message 3.
    static_key: K,
    /// Message 1's datagrams, written once and resent byte for byte
    /// (FX-8(1), (2)).
    msg1: Vec<Vec<u8>>,
    /// When the next resend of message 1 is due.
    next_resend: Deadline,
    /// Resends of message 1 made so far: the next wait is the `n`-th with
    /// `n` this count (FX-8(2)).
    resends: u32,
    /// `FX_HALF_OPEN_MS` after the attempt's first send: a fresh attempt is
    /// due then if one is left (FX-8(3)).
    fresh_due: Deadline,
    /// The message-2 partials, source ignored (FX-8(4)).
    partials: RespFragTable,
}

/// Message 2 read, the key check running (FX-8(6)).
struct Checking<S, K> {
    /// The attempt's index `i`.
    i: u32,
    /// The responder's index `r`: the `sender_index` of the message 2 read.
    r: u32,
    /// The handshake state after message 2.
    noise: S,
    /// The handle to our static key, for message 3.
    static_key: K,
}

/// Message 3 sent, message 4 awaited (FX-8(7)-(10)).
struct AwaitingMsg4<S> {
    /// The attempt's index `i`.
    i: u32,
    /// The responder's index `r`.
    r: u32,
    /// `t3` + `FX_MSG4_WAIT_MS`, from the **first** send of message 3, never
    /// restarted (FX-8(8), (10)).
    wait_end: Deadline,
    /// The handshake state after message 3.
    noise: S,
    /// Message 3's datagrams, written once and resent byte for byte
    /// (FX-8(7)).
    msg3: Vec<Vec<u8>>,
    /// When the next resend of message 3 is due.
    next_resend: Deadline,
    /// Resends of message 3 made so far; the schedule restarts at `n` = 0
    /// from `t3` (FX-11).
    resends: u32,
    /// The message-4 partials (FX-8(8)).
    partials: RespFragTable,
}

/// The dial's state (FX-8).
enum State<A, C, M> {
    /// Awaiting message 2 for the current attempt (FX-8(1)-(5)).
    AwaitingMsg2(Box<A>),
    /// Checking the claimed key (FX-8(6)).
    Checking(Box<C>),
    /// Awaiting message 4 (FX-8(7)-(10)).
    AwaitingMsg4(Box<M>),
    /// Message 4 read, the installed connection confirming (FX-8(13)).
    Confirming {
        /// `FX_CONFIRM_WAIT_MS` after message 4 was read, never restarted.
        until: Deadline,
    },
    /// The dial ended (FX-8(12)); its report went out as `FxOutput::Ended`.
    Ended,
    /// Between two states inside one call; never observable between calls.
    Transient,
}

/// The state, spelled for one dial's suite and identity.
type DialState<F, J> = State<
    Attempt<SentOf<F, J>, PrivateKeyOf<J>>,
    Checking<CheckingOf<F, J>, PrivateKeyOf<J>>,
    AwaitingMsg4<ConfirmingOf<F, J>>,
>;

/// The initiator of one first-contact dial (FX-8): see the module
/// documentation.
pub(crate) struct FxInitiator<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// Our identity, opened once per attempt (FX-8(1)).
    identity: J,
    /// The secret, until message 3 is sent or the dial ends (FX-12(2)).
    secret: Option<Box<Psk>>,
    /// The mac1 key, until message 4 is read or the dial ends (FX-6,
    /// FX-12(2)).
    mac1_key: Option<Box<FxMac1Key>>,
    /// The handshake's prologue (FX-2(4)).
    prologue: Vec<u8>,
    /// The responder's address `A`.
    peer: SocketAddr,
    /// The dial's deadline `D`, at most `FX_WINDOW_MAX_S` after its start
    /// (FX-8(11), FX-11(3)).
    deadline: Deadline,
    /// The configuration the installed connection is minted from.
    config: Config,
    /// The dial's CSPRNG: indices and the connection's seed.
    rng: ChaCha20Rng,
    /// Every `i` this dial drew, so none repeats (FX-8(1)). Created with its
    /// full capacity.
    indices: Vec<u32>,
    /// Attempts started, a failed one included: at most `MAX_ATTEMPTS`.
    attempts_started: usize,
    /// The `i` of the current (or last) attempt; 0 before any is drawn.
    current_i: u32,
    /// Whether message 3 has been sent (FX-8(7), FX-9(8)).
    msg3_sent: bool,
    /// The dial's state.
    state: DialState<F, J>,
    /// The drain.
    outputs: VecDeque<FxOutput<F>>,
    /// mac1 verifications made, for the tests.
    #[cfg(test)]
    mac1_verifications: u64,
}

impl<F, J> FxInitiator<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// [`new_boxed`](Self::new_boxed) over a secret given by value, for the
    /// tests only: everything else starts a dial with `new_boxed`, so a
    /// secret never leaves the box it arrived in.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        now: Instant,
        identity: J,
        secret: Psk,
        context: FxContext,
        peer: SocketAddr,
        within: Duration,
        config: &Config,
        seed: [u8; 32],
    ) -> Self {
        Self::new_boxed(
            now,
            identity,
            Box::new(secret),
            context,
            peer,
            within,
            config,
            seed,
        )
    }

    /// Start a dial to `peer` at `now` (FX-8): `D` is `now + within`, at
    /// most `FX_WINDOW_MAX_S` (120 s) (FX-11(3)), and the first attempt
    /// starts at once (FX-8(1)).
    ///
    /// The caller guarantees that `within` is at most 120 s and that the
    /// configured dead timeout is at least `FX_CONFIRM_WAIT_MS` (6 000 ms),
    /// so that the installed connection outlives the confirmation wait
    /// (FX-8(13)). A `within` above the maximum is cut to it.
    ///
    /// The secret arrives in its box: the dial keeps that box, and the
    /// secret's bytes are not moved again.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_boxed(
        now: Instant,
        identity: J,
        secret: Box<Psk>,
        context: FxContext,
        peer: SocketAddr,
        within: Duration,
        config: &Config,
        seed: [u8; 32],
    ) -> Self {
        let window_max = Duration::from_secs(fx::FX_WINDOW_MAX_S);
        debug_assert!(within <= window_max, "D is at most FX_WINDOW_MAX_S away");
        debug_assert!(
            config.timing_profile().dead_timeout() >= Duration::from_millis(fx::FX_CONFIRM_WAIT_MS),
            "the dead timeout is at least FX_CONFIRM_WAIT_MS"
        );
        let mac1_key = Box::new(FxMac1Key::derive(&secret));
        let mut core = Self {
            identity,
            secret: Some(secret),
            mac1_key: Some(mac1_key),
            prologue: context.prologue(),
            peer,
            deadline: Deadline::after(now, within.min(window_max)),
            config: config.clone(),
            rng: ChaCha20Rng::from_seed(seed),
            indices: Vec::with_capacity(MAX_ATTEMPTS),
            attempts_started: 0,
            current_i: 0,
            msg3_sent: false,
            state: State::Transient,
            outputs: VecDeque::new(),
            #[cfg(test)]
            mac1_verifications: 0,
        };
        core.start_attempt(now, false);
        core
    }

    // ═══════════════════════════════════════════════════════════════════
    // The verbs
    // ═══════════════════════════════════════════════════════════════════

    /// A datagram from `src` (FX-8's arrival table). The gate is
    /// [`classify_fx`] in the initiator's role; an `FX2_FRAG` reaches
    /// message 2's reassembly only while awaiting message 2 (FX-8(4)) and an
    /// `FX4_FRAG` message 4's only while awaiting message 4 (FX-8(8)). The
    /// source address is ignored (FX-8(4)). Data is never this core's: the
    /// driver hands it to the installed connection (FX-8(13)).
    pub(crate) fn handle_datagram(&mut self, now: Instant, _src: SocketAddr, dgram: &[u8]) {
        self.apply_due(now);
        match classify_fx::<F>(FxRole::Initiator, dgram) {
            Some(FxInbound::Fx2 {
                header,
                chunk,
                preimage,
                mac1,
            }) => self.on_msg2_fragment(now, header, chunk, preimage, mac1),
            Some(FxInbound::Fx4 {
                header,
                chunk,
                preimage,
                mac1,
            }) => self.on_msg4_fragment(now, header, chunk, preimage, mac1),
            _ => {}
        }
    }

    /// Apply every deadline due at `now` (FX-11).
    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.apply_due(now);
    }

    /// The application's answer to [`FxOutput::CheckKey`] (FX-8(6)). Only
    /// while checking; due deadlines first, so once `D` has passed no
    /// message 3 is sent and the dial ends "no answer" (FX-8(11)). A refusal
    /// ends it "refused", silently. An acceptance writes message 3 once,
    /// sends it and erases the secret (FX-8(7), FX-12(2)).
    pub(crate) fn key_checked(&mut self, now: Instant, accept: bool) {
        self.apply_due(now);
        if !matches!(self.state, State::Checking(_)) {
            return;
        }
        let State::Checking(checking) = std::mem::replace(&mut self.state, State::Transient) else {
            return;
        };
        let Checking {
            i,
            r,
            noise,
            static_key,
        } = *checking;
        if !accept {
            drop(noise);
            drop(static_key);
            self.end(InitiatorEnd::Refused, false, false);
            return;
        }
        // A suite whose message 4 cannot be reassembled is a local failure,
        // found before any encapsulation.
        let Some(partials) = reassembly(F::MSG4_LEN) else {
            trace_local_failure("message_4_table", &"fragment count outside 1 to 8");
            self.start_attempt(now, true);
            return;
        };
        let (msg3, confirming) = match F::write_msg3(noise, static_key) {
            Ok(written) => written,
            Err(error) => {
                // Every failure to write is ours (FX-8(16)).
                trace_local_failure("write_msg3", &error);
                self.start_attempt(now, true);
                return;
            }
        };
        let framed = self
            .mac1_key
            .as_deref()
            .and_then(|key| frame_fx(FxKind::Fx3, i, r, &msg3, F::MSG3_LEN, key));
        let Some(datagrams) = framed else {
            trace_local_failure("frame_msg3", &"message 3 could not be framed");
            drop(confirming);
            self.start_attempt(now, true);
            return;
        };
        self.transmit_all(&datagrams);
        // t3. The secret is erased now; the mac1 key stays (FX-8(7)).
        self.msg3_sent = true;
        drop(self.secret.take());
        self.state = State::AwaitingMsg4(Box::new(AwaitingMsg4 {
            i,
            r,
            wait_end: Deadline::after(now, Duration::from_millis(fx::FX_MSG4_WAIT_MS)),
            noise: confirming,
            msg3: datagrams,
            next_resend: Deadline::after(now, resend_wait(0)),
            resends: 0,
            partials,
        }));
    }

    /// The installed connection emitted `ConnEvent::Established` (FX-8(13)):
    /// "established" if it came before `FX_CONFIRM_WAIT_MS` after message 4
    /// was read, otherwise "unconfirmed". Only while confirming.
    pub(crate) fn connection_established(&mut self, now: Instant) {
        self.apply_due(now);
        if matches!(self.state, State::Confirming { .. }) {
            self.end(InitiatorEnd::Established, false, false);
        }
    }

    /// The application cancels the dial (FX-8(15)): it ends at once and
    /// silently, "no answer" before message 3, "no proof" after it,
    /// "unconfirmed" after message 4. No deadline is applied first: a due
    /// resend is not sent.
    pub(crate) fn cancel(&mut self, _now: Instant) {
        let end = match self.state {
            State::AwaitingMsg2(_) | State::Checking(_) | State::Transient => {
                InitiatorEnd::NoAnswer
            }
            State::AwaitingMsg4(_) => InitiatorEnd::NoProof,
            State::Confirming { .. } => InitiatorEnd::Unconfirmed,
            State::Ended => return,
        };
        self.end(end, false, true);
    }

    /// The next output: a queued one, else the terminal
    /// [`FxOutput::Timeout`] carrying [`next_deadline`](Self::next_deadline).
    pub(crate) fn poll_output(&mut self) -> FxOutput<F> {
        match self.outputs.pop_front() {
            Some(output) => output,
            None => FxOutput::Timeout(self.next_deadline()),
        }
    }

    /// The earliest armed deadline (FX-11): `D`, the fresh-attempt time
    /// while one is left and the next resend while awaiting message 2; `D`
    /// while checking; the message-4 wait end and the next resend while
    /// awaiting message 4; the confirmation wait end while confirming. `D`
    /// is not armed after message 3 (FX-8(11)).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let earliest = match &self.state {
            State::AwaitingMsg2(attempt) => {
                let mut earliest = self.deadline.min(attempt.next_resend);
                if self.fresh_attempt_left() {
                    earliest = earliest.min(attempt.fresh_due);
                }
                earliest
            }
            State::Checking(_) => self.deadline,
            State::AwaitingMsg4(waiting) => waiting.wait_end.min(waiting.next_resend),
            State::Confirming { until } => *until,
            State::Ended | State::Transient => return None,
        };
        earliest.as_instant()
    }

    /// Whether message 3 has been sent: from then on the secret is spent
    /// (FX-8(12), FX-9(8)).
    pub(crate) fn message_3_sent(&self) -> bool {
        self.msg3_sent
    }

    /// Whether the dial has ended.
    pub(crate) fn is_ended(&self) -> bool {
        matches!(self.state, State::Ended)
    }

    // ═══════════════════════════════════════════════════════════════════
    // Attempts (FX-8(1)-(3), (16))
    // ═══════════════════════════════════════════════════════════════════

    /// Start an attempt at `now`, and another at once after each local
    /// failure while one is left (FX-8(1), (3), (16)). With none left the
    /// dial ends "no answer", `local` when the failure that used the last
    /// one was ours; `last_local` says that of the failure that led here.
    /// `D` passed first ends the dial "no answer" (FX-8(11)).
    ///
    /// The previous attempt, if any, has already been dropped: its index,
    /// partials and ephemeral key are gone, and nothing more is sent under
    /// them (FX-8(3)).
    fn start_attempt(&mut self, now: Instant, last_local: bool) {
        let mut last_local = last_local;
        loop {
            if self.deadline.is_due(now) {
                self.end(InitiatorEnd::NoAnswer, false, false);
                return;
            }
            if !self.fresh_attempt_left() {
                self.end(InitiatorEnd::NoAnswer, last_local, false);
                return;
            }
            match self.try_attempt(now) {
                Some(attempt) => {
                    self.state = State::AwaitingMsg2(Box::new(attempt));
                    return;
                }
                None => last_local = true,
            }
        }
    }

    /// One attempt (FX-8(1)): open the identity, fill the attempt's provider
    /// cell, draw `i`, write message 1 once, frame it and send it to `A`.
    /// `None` is a local failure (FX-8(16)), already logged; the attempt
    /// counts as started.
    fn try_attempt(&mut self, now: Instant) -> Option<Attempt<SentOf<F, J>, PrivateKeyOf<J>>> {
        self.attempts_started = self.attempts_started.saturating_add(1);
        let (provider, static_key) = match self.identity.open() {
            Ok(opened) => opened,
            Err(error) => {
                trace_local_failure("open", &error);
                return None;
            }
        };
        let cell = DeferredProvider::empty();
        cell.fill(provider);
        let indices = &self.indices;
        let i = draw_index(&mut self.rng, |candidate| indices.contains(&candidate));
        // At most MAX_ATTEMPTS indices, the capacity: never a reallocation.
        if self.indices.len() < self.indices.capacity() {
            self.indices.push(i);
        }
        self.current_i = i;

        let Some(partials) = reassembly(F::MSG2_LEN) else {
            trace_local_failure("message_2_table", &"fragment count outside 1 to 8");
            return None;
        };
        let noise = F::initiator(cell, &self.prologue);
        let Some(secret) = self.secret.as_deref() else {
            // Unreachable: no attempt starts after message 3 or the end.
            trace_local_failure("write_msg1", &"the secret is no longer held");
            return None;
        };
        let (msg1, sent) = match F::write_msg1(noise, secret) {
            Ok(written) => written,
            Err(error) => {
                trace_local_failure("write_msg1", &error);
                return None;
            }
        };
        let framed = self
            .mac1_key
            .as_deref()
            .and_then(|key| frame_fx(FxKind::Fx1, i, 0, &msg1, F::MSG1_LEN, key));
        let Some(datagrams) = framed else {
            trace_local_failure("frame_msg1", &"message 1 could not be framed");
            return None;
        };
        self.transmit_all(&datagrams);
        Some(Attempt {
            i,
            noise: sent,
            static_key,
            msg1: datagrams,
            next_resend: Deadline::after(now, resend_wait(0)),
            resends: 0,
            fresh_due: Deadline::after(now, Duration::from_millis(fx::FX_HALF_OPEN_MS)),
            partials,
        })
    }

    /// Whether a fresh attempt is left: at most `FX_FRESH_ATTEMPTS` per
    /// dial (FX-8(3), FX-11(2)).
    fn fresh_attempt_left(&self) -> bool {
        self.attempts_started < MAX_ATTEMPTS
    }

    // ═══════════════════════════════════════════════════════════════════
    // Deadlines (FX-11)
    // ═══════════════════════════════════════════════════════════════════

    /// Apply the deadlines due at `now`, the ending ones first: `D` before
    /// message 3 (FX-8(11)), then a fresh attempt (FX-8(3)), then one
    /// resend (FX-8(2), (7)); the message-4 wait end (FX-8(10)); the
    /// confirmation wait end (FX-8(13)).
    fn apply_due(&mut self, now: Instant) {
        match &mut self.state {
            State::AwaitingMsg2(attempt) => {
                if self.deadline.is_due(now) {
                    self.end(InitiatorEnd::NoAnswer, false, false);
                } else if attempt.fresh_due.is_due(now) && self.attempts_started < MAX_ATTEMPTS {
                    // Abandon (FX-8(3)): the attempt goes whole, its
                    // ephemeral key, index and partials with it.
                    self.state = State::Transient;
                    self.start_attempt(now, false);
                } else if attempt.next_resend.is_due(now) {
                    // The n-th wait runs from the previous send (FX-8(2)):
                    // this resend is the n-th send after the first.
                    attempt.resends = attempt.resends.saturating_add(1);
                    attempt.next_resend = Deadline::after(now, resend_wait(attempt.resends));
                    let peer = self.peer;
                    self.outputs
                        .extend(attempt.msg1.iter().map(|data| Self::transmit(peer, data)));
                }
            }
            State::Checking(_) => {
                if self.deadline.is_due(now) {
                    self.end(InitiatorEnd::NoAnswer, false, false);
                }
            }
            State::AwaitingMsg4(waiting) => {
                if waiting.wait_end.is_due(now) {
                    self.end(InitiatorEnd::NoProof, false, false);
                } else if waiting.next_resend.is_due(now) {
                    waiting.resends = waiting.resends.saturating_add(1);
                    waiting.next_resend = Deadline::after(now, resend_wait(waiting.resends));
                    let peer = self.peer;
                    self.outputs
                        .extend(waiting.msg3.iter().map(|data| Self::transmit(peer, data)));
                }
            }
            State::Confirming { until } => {
                if until.is_due(now) {
                    self.end(InitiatorEnd::Unconfirmed, false, false);
                }
            }
            State::Ended | State::Transient => {}
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Arrivals (FX-8(4)-(9))
    // ═══════════════════════════════════════════════════════════════════

    /// An `FX2_FRAG` (FX-8(4), (5)): only while awaiting message 2, only
    /// for the current `i`, only with a valid mac1; grouped by
    /// (`receiver_index`, `sender_index`), first copy winning. The first
    /// complete message 2 consumes the attempt and is read.
    fn on_msg2_fragment(
        &mut self,
        now: Instant,
        header: FxRespHeader,
        chunk: &[u8],
        preimage: &[u8],
        mac1: &[u8],
    ) {
        let State::AwaitingMsg2(attempt) = &mut self.state else {
            return;
        };
        if header.receiver_index != attempt.i {
            return;
        }
        let Some(key) = self.mac1_key.as_deref() else {
            return;
        };
        #[cfg(test)]
        {
            self.mac1_verifications = self.mac1_verifications.saturating_add(1);
        }
        if !key.verify(preimage, mac1) {
            return;
        }
        let Some(msg2) = attempt.partials.accept(
            now,
            header.receiver_index,
            header.sender_index,
            header.frag_index,
            chunk,
        ) else {
            return;
        };
        // The attempt is consumed: its resends stop, its other partials and
        // message 1's datagrams go (FX-8(4), (5)).
        let State::AwaitingMsg2(attempt) = std::mem::replace(&mut self.state, State::Transient)
        else {
            return;
        };
        let Attempt {
            i,
            noise,
            static_key,
            ..
        } = *attempt;
        match F::read_msg2(noise, &msg2) {
            Ok((claimed, noise)) => {
                self.state = State::Checking(Box::new(Checking {
                    i,
                    r: header.sender_index,
                    noise,
                    static_key,
                }));
                self.outputs.push_back(FxOutput::CheckKey { claimed });
            }
            Err(error) => {
                // A fresh attempt at once if one is left, else "no answer"
                // (FX-8(5)); our own decapsulation failing is local
                // (FX-8(16)).
                let local = is_local(&error);
                if local {
                    trace_local_failure("read_msg2", &error);
                }
                drop(static_key);
                self.start_attempt(now, local);
            }
        }
    }

    /// An `FX4_FRAG` (FX-8(8), (9)): only while awaiting message 4, only
    /// with (`r`, `i`), only with a valid mac1. A complete message 4 is read
    /// only if it completed before `t3` + `FX_MSG4_WAIT_MS`; reading it
    /// proves the responder, and its keys go into a connection that confirms
    /// them (FX-8(13)).
    fn on_msg4_fragment(
        &mut self,
        now: Instant,
        header: FxRespHeader,
        chunk: &[u8],
        preimage: &[u8],
        mac1: &[u8],
    ) {
        let State::AwaitingMsg4(waiting) = &mut self.state else {
            return;
        };
        if header.sender_index != waiting.r || header.receiver_index != waiting.i {
            return;
        }
        let Some(key) = self.mac1_key.as_deref() else {
            return;
        };
        #[cfg(test)]
        {
            self.mac1_verifications = self.mac1_verifications.saturating_add(1);
        }
        if !key.verify(preimage, mac1) {
            return;
        }
        let Some(msg4) = waiting.partials.accept(
            now,
            header.receiver_index,
            header.sender_index,
            header.frag_index,
            chunk,
        ) else {
            return;
        };
        if waiting.wait_end.is_due(now) {
            // Completed at or after t3 + FX_MSG4_WAIT_MS: not read
            // (FX-11(2)). The due deadlines already ended the dial; this is
            // the same rule, checked where the message completes.
            self.end(InitiatorEnd::NoProof, false, false);
            return;
        }
        let State::AwaitingMsg4(waiting) = std::mem::replace(&mut self.state, State::Transient)
        else {
            return;
        };
        // Message 3's datagrams and the partials go with the state.
        let AwaitingMsg4 { i, r, noise, .. } = *waiting;
        match F::read_msg4(noise, &msg4, self.epoch()) {
            Ok((proven, seal, open)) => {
                // Message 4 read: the mac1 key is erased (FX-12(2)).
                drop(self.mac1_key.take());
                let seed = conn_seed(&mut self.rng, &self.config);
                let mut core = Box::new(Connection::<F>::connecting_kem(seed));
                core.install_kem_attempt(
                    now,
                    Install {
                        session: EstablishedSession {
                            seal,
                            open,
                            our_index: i,
                            peer_index: r,
                            anchor: self.peer,
                        },
                        role: Role::Initiator,
                        // A dialled anchor is validated (FX-9(5)).
                        anchor_from_msg1: false,
                    },
                );
                self.state = State::Confirming {
                    until: Deadline::after(now, Duration::from_millis(fx::FX_CONFIRM_WAIT_MS)),
                };
                self.outputs.push_back(FxOutput::Installed {
                    core,
                    remote_static: proven,
                });
            }
            Err(error) => {
                // "no proof" (FX-8(9)); our own decapsulation failing is
                // local (FX-8(16)).
                let local = is_local(&error);
                if local {
                    trace_local_failure("read_msg4", &error);
                }
                self.end(InitiatorEnd::NoProof, local, false);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Helpers
    // ═══════════════════════════════════════════════════════════════════

    /// End the dial (FX-8(12)) and erase what it held (FX-12(2)): the
    /// secret, the mac1 key, and the state with its Noise state, ephemeral
    /// key, static key handle, stored datagrams and partials.
    fn end(&mut self, end: InitiatorEnd, local: bool, cancelled: bool) {
        drop(self.secret.take());
        drop(self.mac1_key.take());
        let report = EndReport {
            end: End::Initiator(end),
            local,
            cancelled,
        };
        self.state = State::Ended;
        self.outputs.push_back(FxOutput::Ended(report));
    }

    /// The session's rekey epoch, as the endpoint's own sessions use.
    fn epoch(&self) -> NonZeroU64 {
        self.config.epoch_size()
    }

    /// Queue every datagram of one message for `A`.
    fn transmit_all(&mut self, datagrams: &[Vec<u8>]) {
        let peer = self.peer;
        self.outputs
            .extend(datagrams.iter().map(|data| Self::transmit(peer, data)));
    }

    /// One datagram for `peer`.
    fn transmit(peer: SocketAddr, data: &[u8]) -> FxOutput<F> {
        FxOutput::Transmit(Transmit {
            to: peer,
            data: data.to_vec(),
        })
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Test accessors
// ═══════════════════════════════════════════════════════════════════════

#[cfg(test)]
impl<F, J> FxInitiator<F, J>
where
    J: Identity<Suite: Channel<Curve = F::Kem>>,
    J::Provider: KemProvider<F::Kem>,
    F: FirstContactSteps<DeferredProvider<J::Provider>>,
{
    /// Attempts started by this dial, a locally failed one included: at
    /// most 4 (FX-8(3)).
    pub(crate) fn attempts_started(&self) -> usize {
        self.attempts_started
    }

    /// The `i` of the current attempt (of the last one once it is
    /// consumed); 0 before any is drawn.
    pub(crate) fn current_i(&self) -> u32 {
        self.current_i
    }

    /// Whether the secret is held (FX-12(2)).
    pub(crate) fn holds_secret(&self) -> bool {
        self.secret.is_some()
    }

    /// Whether the mac1 key is held (FX-12(2)).
    pub(crate) fn holds_mac1_key(&self) -> bool {
        self.mac1_key.is_some()
    }

    /// Whether the Noise state of an attempt not yet past message 2, which
    /// holds its ephemeral key, is held (FX-12(2)).
    pub(crate) fn holds_ephemeral(&self) -> bool {
        matches!(self.state, State::AwaitingMsg2(_))
    }

    /// Whether any Noise state is held: awaiting message 2, checking or
    /// awaiting message 4 (FX-12(2)).
    pub(crate) fn holds_noise(&self) -> bool {
        matches!(
            self.state,
            State::AwaitingMsg2(_) | State::Checking(_) | State::AwaitingMsg4(_)
        )
    }

    /// The message-2 partials held; 0 when not awaiting message 2.
    pub(crate) fn msg2_partials(&self) -> usize {
        match &self.state {
            State::AwaitingMsg2(attempt) => attempt.partials.len(),
            _ => 0,
        }
    }

    /// The message-4 partials held; 0 when not awaiting message 4.
    pub(crate) fn msg4_partials(&self) -> usize {
        match &self.state {
            State::AwaitingMsg4(waiting) => waiting.partials.len(),
            _ => 0,
        }
    }

    /// The mac1 verifications this core has made (FX-6(4)).
    pub(crate) fn mac1_verifications(&self) -> u64 {
        self.mac1_verifications
    }
}
