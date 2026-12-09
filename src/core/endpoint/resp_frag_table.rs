//! The initiator's message-2 reassembly table (ruling 289 item 15, ruling
//! 299 item 1). Slice S6.
//!
//! One table per KEM dial **attempt**: it is created empty when the
//! attempt is built and cleared at that attempt's completion, at the next
//! retry, at the give-up, at a cancel and at the acknowledgement. A
//! `RESP_FRAG` reaches it only after the endpoint has checked that its
//! `receiver_index` names the current attempt of a live pending dial and
//! that its mac1 verifies under **our** static (ruling 289: "a `RESP_FRAG`
//! [is keyed] on the initiator's").
//!
//! Keyed on the pair (`receiver_index`, the responder's `sender_index`),
//! with no source address (ruling 299 item 1: "Fragments of two different
//! message 2s never mix"). A partial spends nothing; the first **complete**
//! message is returned and the caller spends the attempt on it (ruling 299
//! item 2).
//!
//! **The bound and the lifetime are PROVISIONAL, not a decision**: ruling
//! 289 leaves "the bound on partials per pending dial" to be "fixed by
//! measurement before implementation", and no measurement has fixed it
//! yet. At most [`RESP_PARTIALS_PER_ATTEMPT`] partials are held, the least
//! complete evicted (on a tie, the one with the oldest last refresh, the
//! tie-break ruling 289 item 5 takes for the responder's table), and a partial older than
//! [`kem::RESP_PARTIAL_TTL`] is never completed and is removed at the next
//! fragment. The ageing is
//! **lazy**, checked when a fragment arrives, so the table adds no deadline
//! and no step to ruling 76's ordered list; the memory it can hold is
//! bounded by the cap and freed at the latest at the next retry.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::constants::kem;
use crate::packet::fragment::{chunk_len, chunk_offset, frag_count};

/// Two partials per attempt, PROVISIONAL (see the module documentation):
/// as many as one source may hold in the responder's table
/// (`FRAG_PARTIALS_PER_SOURCE`), an answered message 1 and an answered
/// duplicate of it.
pub(crate) const RESP_PARTIALS_PER_ATTEMPT: usize = 2;

struct Partial {
    buf: Box<[u8]>,
    received: u8,
    held: u8,
    created: Instant,
    /// When the partial last gained a fragment, as a table-wide sequence
    /// number (a duplicate does not refresh).
    refreshed: u64,
}

/// See the module documentation.
pub(crate) struct RespFragTable {
    partials: BTreeMap<(u32, u32), Partial>,
    msg_len: usize,
    count: usize,
    cap: usize,
    ttl: Duration,
    next_seq: u64,
}

impl RespFragTable {
    /// An empty table for a message 2 of `msg_len` bytes.
    pub(crate) fn new(msg_len: usize) -> Self {
        let count = frag_count(msg_len, kem::RESP_FRAG_OVERHEAD);
        debug_assert!(count <= u8::BITS as usize, "the bitmap is a u8");
        Self {
            partials: BTreeMap::new(),
            msg_len,
            count,
            cap: RESP_PARTIALS_PER_ATTEMPT,
            ttl: kem::RESP_PARTIAL_TTL,
            next_seq: 0,
        }
    }

    /// Test-only: set the bound and the lifetime.
    #[cfg(test)]
    #[allow(dead_code)] // INTEGRATION (S6): its callers are the S6 tests.
    pub(crate) fn set_limits(&mut self, cap: usize, ttl: Duration) {
        self.cap = cap.max(1);
        self.ttl = ttl;
    }

    /// Buffer one fragment; the whole message 2 when it completes.
    ///
    /// A duplicate fragment changes nothing ("first copy wins", as in the
    /// responder's table). A fragment whose index or length is wrong for
    /// the suite is ignored (the gate already refused it; this is the
    /// no-panic re-check).
    pub(crate) fn accept(
        &mut self,
        now: Instant,
        receiver_index: u32,
        responder_index: u32,
        frag_index: u8,
        chunk: &[u8],
    ) -> Option<Vec<u8>> {
        self.expire(now);
        let index = usize::from(frag_index);
        if index >= self.count {
            return None;
        }
        let offset = chunk_offset(self.msg_len, self.count, index);
        let len = chunk_len(self.msg_len, self.count, index);
        if len == 0 || chunk.len() != len {
            return None;
        }
        let key = (receiver_index, responder_index);
        if !self.partials.contains_key(&key) {
            self.make_room();
            self.partials.insert(
                key,
                Partial {
                    buf: vec![0u8; self.msg_len].into_boxed_slice(),
                    received: 0,
                    held: 0,
                    created: now,
                    refreshed: 0,
                },
            );
        }
        let partial = self.partials.get_mut(&key)?;
        let bit = 1u8 << index;
        if partial.received & bit != 0 {
            return None;
        }
        partial
            .buf
            .get_mut(offset..offset + len)?
            .copy_from_slice(chunk);
        partial.received |= bit;
        partial.held += 1;
        partial.refreshed = self.next_seq;
        self.next_seq += 1;
        if usize::from(partial.held) == self.count {
            let done = self.partials.remove(&key)?;
            return Some(done.buf.into_vec());
        }
        None
    }

    /// Discard every partial (completion, retry, give-up, cancel, ack).
    pub(crate) fn clear(&mut self) {
        self.partials.clear();
    }

    /// The partials held (tests and memory measurement).
    #[allow(dead_code)] // INTEGRATION (S6): its callers are the S6 tests.
    pub(crate) fn len(&self) -> usize {
        self.partials.len()
    }

    fn expire(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.partials
            .retain(|_, p| p.created.checked_add(ttl).is_none_or(|expiry| now < expiry));
    }

    fn make_room(&mut self) {
        while self.partials.len() >= self.cap {
            let Some(victim) = self
                .partials
                .iter()
                .min_by_key(|(_, p)| (p.held, p.refreshed))
                .map(|(k, _)| *k)
            else {
                return;
            };
            self.partials.remove(&victim);
        }
    }
}
