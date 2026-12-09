//! Ruling 289's responder reassembly table: KEM message 1, put back
//! together from its `INIT_FRAG`s before it reaches §6.3's queue.
//!
//! # What it is, and what it is not
//!
//! A *partial* is a message 1 whose fragments have not all arrived. Partials
//! live here, **separate from §6.3's stage-0 queue: a partial is not an
//! `Intro`** (ruling 289 responder item 1). Only a complete message leaves
//! the table, and only then does it meet ruling 302's bucket and the queue.
//!
//! Only fragments that passed mac1 on our static reach this table: the
//! endpoint verifies mac1 on **every** fragment before calling
//! [`FragTable::accept`] (ruling 289: *"mac1 is verified on every fragment
//! before the fragment is buffered"*), so nothing is buffered from anyone
//! who does not know our public key.
//!
//! # The rules
//!
//! A partial is keyed on (source `SocketAddr`, initiator `sender_index`)
//! (item 2): the full source address, not §6.3's per-IP key, so one IP can
//! hold partials from many ports, bounded by the table's capacity rather
//! than by a per-IP cap. Partials do not count toward
//! `INTRO_MAX_PER_SOURCE` (item 9); the completed message does, when it
//! enters the queue.
//!
//! [`accept`](FragTable::accept) takes one fragment:
//!
//! 1. **Expiry first.** Every partial whose lifetime has run out is removed
//!    before the fragment is looked at, so no fragment ever reaches an
//!    expired partial, even when the shell runs `handle_timeout` late.
//! 2. **A new key** opens a partial. If its source already holds
//!    [`FRAG_PARTIALS_PER_SOURCE`] partials, the least complete of them is
//!    replaced (item 3); otherwise, if the table holds
//!    [`FRAG_TABLE_CAP`] partials, the least complete in the whole table is
//!    evicted (item 5). The newcomer always enters. The first fragment
//!    reserves the whole message (ruling 308 answer 8: one buffer plus a
//!    bitmap).
//! 3. **A `frag_index` the partial already holds is dropped**, without
//!    comparing bytes and without refreshing the partial: the first copy
//!    wins (item 4).
//! 4. Otherwise the chunk is copied to its place in the message and the
//!    partial is refreshed.
//! 5. **When every index is present** the message and its `sender_index`
//!    leave the table (item 6), and the caller charges the bucket.
//!
//! "Least complete" is the partial holding the fewest fragments; a tie goes
//! to the one whose most recent accepted fragment arrived longest ago
//! (item 5, and ruling 308 answer 11 for the per-source rule). A tie on both
//! goes to the partial created first, so the choice never depends on map
//! order or a hash seed.
//!
//! A straggler for a key that has already completed opens a new
//! one-fragment partial that cannot complete; being least complete, it is
//! the first evicted, and it ages out (item 7).
//!
//! # Bounded, and aged: §6.1's carve-out
//!
//! §6.1 forbids anything durable keyed on the source address or
//! `sender_index`. This table is keyed on both, and it is the second
//! structure in the endpoint keyed on an unauthenticated quantity (the
//! first is the intro queue's `by_addr`). Ruling 289 item 10 admits it on
//! the grounds that admit `by_addr`: it is **bounded**, and **every partial
//! ages out**.
//!
//! * Bounded: at most [`FRAG_TABLE_CAP`] partials at every instant, and at
//!   most [`FRAG_PARTIALS_PER_SOURCE`] per source `SocketAddr`. Only a new
//!   key inserts, and it first removes a partial whenever the table or its
//!   source is at its bound. The message buffers therefore never exceed
//!   `FRAG_TABLE_CAP × MSG1_LEN` bytes: 256 × 4748 = 1 215 488 B on
//!   ML-KEM-1024 and 256 × 3500 = 896 000 B on ML-KEM-768, plus each
//!   entry's fixed bookkeeping and the map's own nodes. That bound holds
//!   with traffic and without it.
//! * Aged: a partial is removed [`FRAG_PARTIAL_TTL`] after its **first**
//!   fragment arrived, whatever arrives later (ruling 308 answer 10). The
//!   endpoint announces the earliest expiry in its deadline and removes due
//!   partials in `handle_timeout`, so on a quiet endpoint every buffer is
//!   freed at its expiry, not at the next fragment.
//!
//! # Cost
//!
//! Per fragment, after mac1: one expiry sweep over at most
//! [`FRAG_TABLE_CAP`] partials, at most one victim scan of the same size,
//! and one `MSG1_LEN` allocation for a new key. Per deadline read: one scan
//! for the earliest expiry.
//!
//! [`FRAG_TABLE_CAP`]: crate::constants::kem::FRAG_TABLE_CAP
//! [`FRAG_PARTIALS_PER_SOURCE`]: crate::constants::kem::FRAG_PARTIALS_PER_SOURCE
//! [`FRAG_PARTIAL_TTL`]: crate::constants::kem::FRAG_PARTIAL_TTL

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use crate::constants::kem;
use crate::core::Deadline;
use crate::packet::fragment;

/// One message-1 partial: one buffer of the whole message plus a bitmap of
/// the fragments it holds (ruling 308 answer 8).
struct Partial {
    /// Exactly `MSG1_LEN` bytes, reserved when the first fragment arrived.
    buf: Box<[u8]>,
    /// Bit `i` is set once fragment `i` has been accepted.
    received: u8,
    /// How many fragments have been accepted: the number of bits set in
    /// `received`. "Least complete" compares this.
    held: u8,
    /// When the first fragment arrived: the origin of the lifetime.
    created: Instant,
    /// When the most recent accepted fragment arrived: the eviction tie.
    refreshed: Instant,
    /// Creation order, the final tie when two partials hold as many
    /// fragments and were last refreshed at the same instant.
    seq: u64,
}

impl Partial {
    /// When this partial is removed: [`kem::FRAG_PARTIAL_TTL`] after its
    /// first fragment, whatever arrives later (ruling 308 answer 10).
    /// Derived without overflow (ruling 284): an unrepresentable sum is never
    /// due and never announced.
    fn expiry(&self) -> Deadline {
        Deadline::after(self.created, kem::FRAG_PARTIAL_TTL)
    }

    /// The eviction order: fewest fragments, then oldest last refresh, then
    /// earliest created. The smallest key is the victim.
    fn victim_key(&self) -> (u8, Instant, u64) {
        (self.held, self.refreshed, self.seq)
    }
}

/// Ruling 289's responder reassembly table (see the module documentation).
pub(crate) struct FragTable {
    partials: BTreeMap<(SocketAddr, u32), Partial>,
    /// The most partials the table holds: [`kem::FRAG_TABLE_CAP`].
    cap: usize,
    /// The suite's message-1 length, which every buffer reserves.
    msg_len: usize,
    /// How many fragments carry one message 1.
    count: usize,
    next_seq: u64,
}

impl FragTable {
    /// An empty table for messages of `msg_len` bytes carried in `count`
    /// fragments, holding at most `cap` partials. Allocates nothing.
    pub(crate) fn new(cap: usize, msg_len: usize, count: usize) -> Self {
        debug_assert!(count <= u8::BITS as usize, "one bitmap bit per fragment");
        Self {
            partials: BTreeMap::new(),
            cap,
            msg_len,
            count,
            next_seq: 0,
        }
    }

    /// Take one mac1-valid fragment from `src`. Returns the whole message 1
    /// when this fragment completes it, and `None` otherwise.
    ///
    /// The caller has already passed the fragment through the length gate,
    /// so `frag_index` is below the count and `chunk` has the exact length of
    /// its index. A fragment that is not is refused here too, before it can
    /// open a partial, and never panics.
    pub(crate) fn accept(
        &mut self,
        now: Instant,
        src: SocketAddr,
        sender_index: u32,
        frag_index: u8,
        chunk: &[u8],
    ) -> Option<Vec<u8>> {
        // No fragment reaches a partial at or after its expiry, even when
        // `handle_timeout` has not run yet.
        self.expire(now);

        let index = usize::from(frag_index);
        if index >= self.count
            || chunk.len() != fragment::chunk_len(self.msg_len, self.count, index)
        {
            return None;
        }
        let bit = 1u8.checked_shl(u32::from(frag_index))?;
        let offset = fragment::chunk_offset(self.msg_len, self.count, index);

        let key = (src, sender_index);
        if !self.partials.contains_key(&key) {
            self.make_room_for(src);
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.partials.insert(
                key,
                Partial {
                    buf: vec![0; self.msg_len].into_boxed_slice(),
                    received: 0,
                    held: 0,
                    created: now,
                    refreshed: now,
                    seq,
                },
            );
        }

        let partial = self.partials.get_mut(&key)?;
        if partial.received & bit != 0 {
            // First copy wins: no byte is compared and nothing is refreshed.
            return None;
        }
        partial
            .buf
            .get_mut(offset..offset.checked_add(chunk.len())?)?
            .copy_from_slice(chunk);
        partial.received |= bit;
        partial.held += 1;
        partial.refreshed = now;
        if usize::from(partial.held) < self.count {
            return None;
        }
        self.partials.remove(&key).map(|p| p.buf.into_vec())
    }

    /// Remove one partial if a new key from `src` would exceed a bound: the
    /// per-source bound first, and only if it does not apply the table's.
    fn make_room_for(&mut self, src: SocketAddr) {
        let from_src = self.partials.keys().filter(|(a, _)| *a == src).count();
        let victim = if from_src >= kem::FRAG_PARTIALS_PER_SOURCE {
            Self::least(self.partials.iter().filter(|((a, _), _)| *a == src))
        } else if self.partials.len() >= self.cap {
            Self::least(self.partials.iter())
        } else {
            None
        };
        if let Some(victim) = victim {
            self.partials.remove(&victim);
        }
    }

    /// The key of the least complete partial among `partials`.
    fn least<'a>(
        partials: impl Iterator<Item = (&'a (SocketAddr, u32), &'a Partial)>,
    ) -> Option<(SocketAddr, u32)> {
        partials
            .min_by_key(|(_, p)| p.victim_key())
            .map(|(key, _)| *key)
    }

    /// Remove every partial whose expiry is due at `now`, that is, every
    /// partial whose first fragment arrived [`kem::FRAG_PARTIAL_TTL`] or
    /// more ago. Silent: removal emits nothing.
    pub(crate) fn expire(&mut self, now: Instant) {
        self.partials.retain(|_, p| !p.expiry().is_due(now));
    }

    /// The earliest representable expiry among the stored partials, or
    /// `None` when there is none to announce.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.partials
            .values()
            .map(Partial::expiry)
            .filter_map(Deadline::as_instant)
            .min()
    }

    /// Partials stored now, expired ones not yet removed included.
    #[cfg(test)]
    // INTEGRATION (S4): its caller is tests_frag.rs; the integrator removes
    // this allow when it uncomments `mod tests_frag;` (ruling 222's form).
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.partials.len()
    }

    /// Fragments held by the partial at (`src`, `sender_index`), expired
    /// ones not yet removed included; `None` when no partial has that key.
    #[cfg(test)]
    // INTEGRATION (S4): its caller is tests_frag.rs; the integrator removes
    // this allow when it uncomments `mod tests_frag;` (ruling 222's form).
    #[allow(dead_code)]
    pub(crate) fn held(&self, src: SocketAddr, sender_index: u32) -> Option<u8> {
        self.partials.get(&(src, sender_index)).map(|p| p.held)
    }

    /// The message bytes reserved by every stored partial: the sum of their
    /// buffers' lengths.
    #[cfg(test)]
    // INTEGRATION (S4): its caller is tests_frag.rs; the integrator removes
    // this allow when it uncomments `mod tests_frag;` (ruling 222's form).
    #[allow(dead_code)]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.partials.values().map(|p| p.buf.len()).sum()
    }
}
