//! The first-contact cores (`docs/spec/16-first-contact.md` FX-7, FX-8):
//! the types the responder and the initiator share.
//!
//! Each core is a sans-io state machine for one window or one dial, polled
//! as [`crate::core`] describes: `now` is an argument on every
//! mutating call, and every such call is followed by draining
//! `poll_output()` to the terminal [`FxOutput::Timeout`].
//!
//! A first-contact handshake yields at most one connection, an ordinary
//! KEM-family [`Connection`] (FX-9): the responder hands it out established
//! once the initiator's first record opens, the initiator installs its keys
//! into a connection that confirms them.

use std::time::Instant;

use rand_core::Rng;

use crate::config::Config;
use crate::core::connection::Connection;
use crate::core::connection::flow::FlowWindows;
use crate::core::{ConnSeed, Transmit};
use crate::packet::SessionKeys;
use crate::packet::frag_count;

#[cfg(test)]
mod test_identity;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the initiator tests name all four packet types and use the two it sends"
)]
mod tests_initiator;
#[cfg(test)]
mod tests_pair;
#[cfg(test)]
mod tests_responder;
#[cfg(test)]
mod tests_shared;

mod initiator;
mod responder;

pub(crate) use self::initiator::FxInitiator;
pub(crate) use self::responder::FxResponder;

/// One item of a first-contact core's drain.
pub(crate) enum FxOutput<F: SessionKeys> {
    /// Send this datagram.
    Transmit(Transmit),
    /// Initiator: message 2 is read and the responder's static key is
    /// **claimed**; the application decides whether it is the key it
    /// expects before message 3 is written (FX-8).
    CheckKey {
        /// The responder's static key as message 2 carried it.
        claimed: F::RemoteStatic,
    },
    /// Responder: the initiator's first record opened, so the session is
    /// confirmed; here is the connection, established (FX-7).
    Connected {
        /// The established connection core.
        core: Box<Connection<F>>,
        /// The initiator's static key, proven by the handshake.
        remote_static: F::RemoteStatic,
    },
    /// Initiator: message 4 is read and the session's keys are installed
    /// into this connection, which confirms them (FX-8).
    Installed {
        /// The connection core holding the installed keys.
        core: Box<Connection<F>>,
        /// The responder's static key, proven by message 4.
        remote_static: F::RemoteStatic,
    },
    /// The window or the dial ended (FX-1(5)). The core is finished.
    Ended(EndReport),
    /// **Terminal.** The drain is empty; the next armed deadline follows,
    /// or `None` if nothing is armed.
    Timeout(Option<Instant>),
}

impl<F: SessionKeys> std::fmt::Debug for FxOutput<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written because a connection holds hiss cipher states, which
        // are not `Debug` and must not become printable, and a static key
        // type need not be `Debug`.
        match self {
            FxOutput::Transmit(t) => f.debug_tuple("Transmit").field(t).finish(),
            FxOutput::CheckKey { .. } => f.write_str("CheckKey { .. }"),
            FxOutput::Connected { .. } => f.write_str("Connected { .. }"),
            FxOutput::Installed { .. } => f.write_str("Installed { .. }"),
            FxOutput::Ended(report) => f.debug_tuple("Ended").field(report).finish(),
            FxOutput::Timeout(d) => f.debug_tuple("Timeout").field(d).finish(),
        }
    }
}

/// How a responder's window ended (FX-7(14)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponderEnd {
    /// "connected": a confirmation arrived and the connection was handed
    /// out.
    Connected,
    /// "expired": the window's deadline passed with nothing spent.
    Expired,
    /// "unconfirmed": message 4 was written and no confirmation came in
    /// time. Reported distinctly from `Expired`: the responder's static key
    /// reached a holder of the secret.
    Unconfirmed,
    /// The application closed the window.
    Closed,
}

/// How an initiator's dial ended (FX-8(12)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitiatorEnd {
    /// "established": the dial ended with a connection.
    Established,
    /// "no answer": the dial ended before any message 3 was sent.
    NoAnswer,
    /// "refused": the application refused the responder's claimed static
    /// key, before any message 3 was sent.
    Refused,
    /// "no proof": the dial ended after message 3 was sent, without a
    /// proven responder.
    NoProof,
    /// "unconfirmed": the dial ended after message 4 was read, without an
    /// acknowledged confirmation.
    Unconfirmed,
}

/// Which side ended, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// A responder's window ended.
    Responder(ResponderEnd),
    /// An initiator's dial ended.
    Initiator(InitiatorEnd),
}

/// The one report a first-contact core makes when it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EndReport {
    /// Which side ended, and how.
    pub(crate) end: End,
    /// Whether a local failure (our own provider or identity) ended it.
    pub(crate) local: bool,
    /// Whether the application cancelled it.
    pub(crate) cancelled: bool,
}

/// A random **nonzero** index for which `taken` is false (PKT-2).
///
/// A drawn 0 or a taken value is **redrawn**, never mapped to a neighbour,
/// so every admissible value stays equally likely and off-path
/// unpredictable. Drawn from the core's seeded CSPRNG, as the endpoint's
/// own indices are.
///
/// Terminates as long as some nonzero value is not taken; a core takes at
/// most a handful of indices.
pub(crate) fn draw_index<R: Rng + ?Sized>(rng: &mut R, taken: impl Fn(u32) -> bool) -> u32 {
    loop {
        let candidate = rng.next_u32();
        if candidate != 0 && !taken(candidate) {
            return candidate;
        }
    }
}

/// What a first-contact core hands the connection it creates: a fresh
/// per-connection CSPRNG seed, the advertised receive windows and the
/// liveness profile, the three answered from `config` exactly as the
/// endpoint core mints them.
pub(crate) fn conn_seed<R: Rng + ?Sized>(rng: &mut R, config: &Config) -> ConnSeed {
    let mut sub_seed = [0u8; 32];
    rng.fill_bytes(&mut sub_seed);
    ConnSeed {
        sub_seed,
        windows: FlowWindows {
            stream: config.stream_window(),
            connection: config.connection_window(),
        },
        timing_profile: config.timing_profile(),
    }
}

/// The bytes a `msg_len`-byte message occupies on the wire when it is sent
/// with `overhead` bytes per fragment: the message plus one overhead per
/// fragment (FX-5(1), FX-5(4)). For example 1246 for message 1 on
/// ML-KEM-768 (1200 + 2 × 23).
///
/// Saturating: never panics, whatever the arguments.
pub(crate) fn datagram_total(msg_len: usize, overhead: usize) -> u64 {
    let count = frag_count(msg_len, overhead);
    let as_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    as_u64(msg_len).saturating_add(as_u64(count).saturating_mul(as_u64(overhead)))
}
