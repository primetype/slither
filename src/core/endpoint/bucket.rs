//! Ruling 302's endpoint-wide token bucket on inbound message 1s.
//!
//! **One bucket per endpoint, on every suite**, charged once for each
//! complete, mac1-valid message 1 *before* it is queued or read. On the DH
//! family a complete message 1 is one `PKT_HANDSHAKE_INIT` packet that has
//! passed §3.1's exact-length gate and mac1; on the KEM family it will be a
//! message 1 reassembled from mac1-valid fragments, charged at the
//! reassembly's exit by the slice that builds it. Either way the charge is
//! [`Endpoint::charge_message1`](super::Endpoint::charge_message1), and
//! nowhere else: a retry of a parked entry is **not** charged (ruling 293),
//! and the initiator's handling of message 2 is not charged.
//!
//! An empty bucket drops the message **silently**: no reply, no error, no
//! queue entry, no trace, and nothing recorded about its source. A drop is
//! a drop of *well-formed* traffic, not §3.1's malformed tier. The one
//! thing it leaves behind is an endpoint-wide count
//! ([`IntroBucket::dropped`]), keyed on nothing.
//!
//! # What it holds, and what it does not
//!
//! Ruling 302's state — a token count and the instant of the last refill —
//! plus the two settings and the drop count: constant size, whatever the
//! traffic. **Nothing is keyed on the source address, the claimed static or
//! `sender_index`**: §6.1's forbidden "rate-limit bucket" is one keyed on
//! those, and this is not that (ruling 302 item 3): the bucket adds no
//! structure keyed on the source, the claimed static or `sender_index`.
//!
//! # No timer
//!
//! Refill is computed lazily from the `now` the charging call already
//! carries. The bucket never arms a deadline, so `poll_output`'s terminal
//! `Timeout` is the same with and without a refill pending.
//!
//! # Integer arithmetic, and the bound it keeps
//!
//! A refill at `now` converts the time since the last refill into whole
//! tokens, `⌊elapsed_ns × rate / 10⁹⌋`, and moves the last-refill instant
//! forward by the time those whole tokens took, **rounded up** to the
//! nanosecond — not to `now`. The part of `elapsed` that has not yet made a
//! whole token therefore stays between the last-refill instant and `now`,
//! and is counted again at the next refill: nothing is carried in a third
//! field, and nothing drifts upwards. Rounding the advance up can lose less
//! than one nanosecond of credit per refill, never gain one. So over any
//! window of length `t` the bucket admits at most `burst + rate × t`
//! messages: the level it enters the window with is at most `burst`, and
//! the credit it gains inside the window is at most `rate × t`. When the
//! count reaches `burst` the last-refill instant moves to `now`: a full
//! bucket banks nothing, or credit earned before the window could be spent
//! inside it. No floating point anywhere.
//!
//! `now` earlier than the last refill (the cores take `now` as an argument
//! and never read a clock, so a caller can pass one) adds no credit and
//! does not move the last-refill instant backwards; `now` equal to it adds
//! none either. The instant only ever moves to a value at most `now`, so no
//! `Instant` arithmetic here can leave the platform clock's range.
//!
//! # Degenerate settings
//!
//! Neither setting is validated, like the introduction-queue settings
//! beside them in [`Config`](crate::config::Config):
//!
//! * **burst `0`** admits nothing, ever: every inbound message 1 is dropped
//!   and counted, and only outbound dials still work, except one that
//!   crosses the peer's own dial and loses §6.6's tie-break: the peer's
//!   crossing message 1 is dropped here like any other, so this endpoint
//!   never answers it (at any burst, an empty bucket delays such an open
//!   until a retransmit of that message 1 finds a token);
//! * **rate `0`** never refills: the endpoint admits `burst` message 1s in
//!   its lifetime, then nothing;
//! * **`u32::MAX` for both** admits every message 1 in practice (four
//!   billion at one instant, refilled at four billion a second), which is
//!   how a test or a consumer says "do not limit".

use std::time::{Duration, Instant};

/// Nanoseconds in one second, for the refill arithmetic (module docs).
const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Ruling 302's bucket. Crate-private: the public surface is the two
/// [`Config`](crate::config::Config) settings and the drop count.
#[derive(Debug, Clone)]
pub(crate) struct IntroBucket {
    /// Tokens refilled per second.
    rate: u32,
    /// The bucket's capacity, and its level at construction.
    burst: u32,
    /// Whole tokens available. Never above `burst`.
    tokens: u32,
    /// The instant the credited refill reaches: every whole token earned
    /// up to here is in `tokens`, and the time after it has not yet made
    /// one. Never moves backwards, and never past the latest `now`.
    last_refill: Instant,
    /// Message 1s this bucket has dropped, saturating. **Not** bucket state:
    /// it never influences admission; it is the count
    /// [`Endpoint::intro_rate_drops`](super::Endpoint::intro_rate_drops)
    /// exposes.
    dropped: u64,
}

impl IntroBucket {
    /// A full bucket: `burst` tokens at `now`.
    pub(crate) fn new(now: Instant, rate: u32, burst: u32) -> Self {
        Self {
            rate,
            burst,
            tokens: burst,
            last_refill: now,
            dropped: 0,
        }
    }

    /// Take one token if one is available at `now`.
    ///
    /// `true`: a token was taken and the message proceeds unchanged.
    /// `false`: the bucket was empty, the drop is counted, and the caller
    /// drops the message silently.
    pub(crate) fn try_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if let Some(left) = self.tokens.checked_sub(1) {
            self.tokens = left;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }

    /// Message 1s dropped since the endpoint was built, saturating at
    /// `u64::MAX`.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The lazy refill (module docs).
    fn refill(&mut self, now: Instant) {
        if now <= self.last_refill {
            return;
        }
        let room = self.burst.saturating_sub(self.tokens);
        if room == 0 {
            // Full: nothing is banked.
            self.last_refill = now;
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_nanos();
        // < 2^94 ns times a `u32` rate: below 2^126, so this never
        // saturates; saturating anyway, so no input can wrap it.
        let whole = elapsed.saturating_mul(u128::from(self.rate)) / NANOS_PER_SEC;
        if whole == 0 {
            // Not yet one token: the time stays uncredited, and counts at
            // the next refill.
            return;
        }
        match u32::try_from(whole) {
            Ok(whole) if whole < room => {
                self.tokens += whole;
                // The time `whole` tokens took, rounded up. `whole > 0`
                // implies `rate > 0`, and the result is at most `elapsed`,
                // so the new instant is at most `now`.
                let rate = u128::from(self.rate);
                let spent = (u128::from(whole) * NANOS_PER_SEC).div_ceil(rate);
                let advance = u64::try_from(spent / NANOS_PER_SEC).ok().and_then(|secs| {
                    let nanos = u32::try_from(spent % NANOS_PER_SEC).ok()?;
                    Some(Duration::new(secs, nanos))
                });
                self.last_refill = advance
                    .and_then(|d| self.last_refill.checked_add(d))
                    .map_or(now, |at| at.min(now));
            }
            _ => {
                self.tokens = self.burst;
                self.last_refill = now;
            }
        }
    }
}
