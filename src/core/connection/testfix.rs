//! The shared in-crate fixture for the connection core's tests.
//!
//! Shared by several test files so that none of them has to own it.
//!
//! - [`Pair`] is **two real `Connection` cores** over a hand-driven wire.
//! - [`Solo`] is **one core plus a raw hiss half**, so a test can seal a
//!   frame stream the core has no verb for.
//!
//! Assertions belong in the test files, never here.

#![allow(clippy::items_after_statements)]
#![allow(clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::time::Instant;

use super::*;

// ═══════════════════════════════════════════════════════════════════════
// The integration seam
// ═══════════════════════════════════════════════════════════════════════
//
// These two imports name the modules where `Dir` and `StreamRef` live;
// nothing below depends on where they live.
use super::stream_id::Dir;
use super::streams::StreamRef;

use crate::constants::{
    DATA_HEADER_LEN, FRAME_CLOSE, FRAME_MAX_DATA, FRAME_MAX_STREAM_DATA, FRAME_MAX_STREAMS_BIDI,
    FRAME_MAX_STREAMS_UNI, FRAME_PADDING, FRAME_PING, FRAME_RESET_STREAM, FRAME_STREAM_BASE,
    MAX_PLAINTEXT, PKT_DATA, PROLOGUE, REKEY_EPOCH_MSGS, STREAM_FIN, STREAM_LEN, STREAM_OFF,
    VERSION,
};
use crate::core::{EstablishedSession, Install, Role, Transmit};
use crate::error::ConnectionLost;
use crate::identity::Identity;
use crate::packet::{Handshake, ReferenceSuite};
use crate::testutil::CountingIdentity;
use crate::varint::{self, VarInt};

type Suite = ReferenceSuite;
type Id = CountingIdentity<Suite>;

/// Core-level abandonment of a receive half. Dropping a `RecvStream` handle
/// is the shell's act, but the state change is the core's.
///
/// Every abandonment test goes through this shim so the call signature is
/// written in one place. `now` is present because the operation emits
/// credit frames (MAX_DATA, MAX_STREAMS) and every mutating core call takes
/// an instant.
pub(crate) fn abandon_recv(conn: &mut Connection<Suite>, now: Instant, r: StreamRef) {
    conn.abandon_recv(now, r);
}

// ═══════════════════════════════════════════════════════════════════════
// The wire, decoded by hand
// ═══════════════════════════════════════════════════════════════════════

/// One frame off the wire, in this file's own vocabulary.
///
/// Deliberately not `super::frame::Frame`: a codec that agrees with itself
/// about a private type and writes the wrong bytes must fail here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Wire {
    Padding,
    Ping,
    Close {
        code: u64,
        reason: Vec<u8>,
    },
    Reset {
        id: u64,
        code: u64,
        final_size: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
        /// Whether the frame carried an explicit LEN. `false` is the
        /// extends-to-end form, which must be the packet's final frame.
        had_len: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreamsBidi(u64),
    MaxStreamsUni(u64),
    /// A DATAGRAM frame. Every frame type the core can emit needs an arm
    /// here: the fallback arm panics, and the tree still *compiles* without
    /// one, so a missing arm shows only when the tests run.
    Datagram {
        data: Vec<u8>,
        /// `false` ⇒ type `0x30`, no length field: the frame extends to
        /// the end of the plaintext and must be the packet's last. This is
        /// the only form in which a maximum-size (1169-byte) datagram fits
        /// at all.
        had_len: bool,
    },
    /// An ACK frame.
    Ack {
        largest: u64,
        ack_delay: u64,
        /// `(gap, range)` pairs after the first block, in descending
        /// order.
        ranges: Vec<(u64, u64)>,
        first_range: u64,
    },
    /// The `0x1a` PATH_CHALLENGE — eight opaque bytes, no length prefix.
    PathChallenge([u8; 8]),
    /// The `0x1b` PATH_RESPONSE — the same eight bytes, echoed.
    PathResponse([u8; 8]),
}

/// The `0x1a` frame type, as a literal rather than
/// `constants::FRAME_PATH_CHALLENGE`.
///
/// **This is deliberate**: the `Wire` enum exists because "a codec that
/// agrees with itself about a private type and writes the wrong bytes must
/// fail here". Decoding with the crate's own constant is exactly that
/// self-agreement — an implementation that wrote `0x2a` would have a decoder
/// that matched it and a green test run. The literal is the specified code
/// point and `tests/spec_constants.rs` pins the crate constant to the same
/// value from the other side.
pub(crate) const WIRE_PATH_CHALLENGE: u64 = 0x1a;

/// The `0x1b` frame type. See [`WIRE_PATH_CHALLENGE`].
pub(crate) const WIRE_PATH_RESPONSE: u64 = 0x1b;

/// Pull one varint, advancing the cursor. Panics on truncation — a
/// truncated frame stream is a failure, not a `None`.
pub(crate) fn take_varint(buf: &[u8], at: &mut usize) -> u64 {
    let (v, n) = varint::decode(&buf[*at..]).expect("a complete varint");
    *at += n;
    u64::from(v)
}

/// Decode a whole plaintext frame stream.
///
/// Panics, with the offending type byte named, on a frame type **this
/// fixture does not yet decode** — a signal to extend the match below, not
/// a claim about what the core may emit.
pub(crate) fn parse_frames(pt: &[u8]) -> Vec<Wire> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < pt.len() {
        let ty = take_varint(pt, &mut at);
        match ty {
            t if t == FRAME_PADDING => out.push(Wire::Padding),
            t if t == FRAME_PING => out.push(Wire::Ping),
            t if t == FRAME_CLOSE => {
                let code = take_varint(pt, &mut at);
                let len = take_varint(pt, &mut at) as usize;
                let reason = pt[at..at + len].to_vec();
                at += len;
                out.push(Wire::Close { code, reason });
            }
            t if t == FRAME_RESET_STREAM => {
                let id = take_varint(pt, &mut at);
                let code = take_varint(pt, &mut at);
                let final_size = take_varint(pt, &mut at);
                out.push(Wire::Reset {
                    id,
                    code,
                    final_size,
                });
            }
            t if (FRAME_STREAM_BASE..=crate::constants::FRAME_STREAM_MAX).contains(&t) => {
                let id = take_varint(pt, &mut at);
                let offset = if t & STREAM_OFF != 0 {
                    take_varint(pt, &mut at)
                } else {
                    0
                };
                let had_len = t & STREAM_LEN != 0;
                let len = if had_len {
                    take_varint(pt, &mut at) as usize
                } else {
                    pt.len() - at
                };
                let data = pt[at..at + len].to_vec();
                at += len;
                out.push(Wire::Stream {
                    id,
                    offset,
                    data,
                    fin: t & STREAM_FIN != 0,
                    had_len,
                });
            }
            t if t == FRAME_MAX_DATA => out.push(Wire::MaxData(take_varint(pt, &mut at))),
            t if t == FRAME_MAX_STREAM_DATA => {
                let id = take_varint(pt, &mut at);
                let max = take_varint(pt, &mut at);
                out.push(Wire::MaxStreamData { id, max });
            }
            t if t == FRAME_MAX_STREAMS_BIDI => {
                out.push(Wire::MaxStreamsBidi(take_varint(pt, &mut at)));
            }
            t if t == FRAME_MAX_STREAMS_UNI => {
                out.push(Wire::MaxStreamsUni(take_varint(pt, &mut at)));
            }
            t if t == crate::constants::FRAME_DATAGRAM
                || t == crate::constants::FRAME_DATAGRAM_LEN =>
            {
                let had_len = t == crate::constants::FRAME_DATAGRAM_LEN;
                let len = if had_len {
                    take_varint(pt, &mut at) as usize
                } else {
                    pt.len() - at
                };
                let data = pt[at..at + len].to_vec();
                at += len;
                out.push(Wire::Datagram { data, had_len });
            }
            t if t == crate::constants::FRAME_ACK => {
                let largest = take_varint(pt, &mut at);
                let ack_delay = take_varint(pt, &mut at);
                let range_count = take_varint(pt, &mut at);
                let first_range = take_varint(pt, &mut at);
                let mut ranges = Vec::with_capacity(range_count as usize);
                for _ in 0..range_count {
                    let gap = take_varint(pt, &mut at);
                    let len = take_varint(pt, &mut at);
                    ranges.push((gap, len));
                }
                out.push(Wire::Ack {
                    largest,
                    ack_delay,
                    ranges,
                    first_range,
                });
            }
            // Both path frames are fixed width: eight opaque bytes, no
            // varint and no length prefix.
            //
            // The bounds check is an assertion, not leniency: "fewer than 8
            // bytes remain" is the *only* structural error either frame
            // has, so a core that emitted a truncated one has produced
            // a packet its peer must kill the connection over, and this
            // fixture must say so rather than index out of bounds.
            t if t == WIRE_PATH_CHALLENGE || t == WIRE_PATH_RESPONSE => {
                assert!(
                    pt.len() - at >= 8,
                    "a path frame carries exactly 8 opaque bytes; the \
                     core emitted {} — that is a structural error and \
                     the peer would CLOSE on it",
                    pt.len() - at,
                );
                let mut v = [0u8; 8];
                v.copy_from_slice(&pt[at..at + 8]);
                at += 8;
                if t == WIRE_PATH_CHALLENGE {
                    out.push(Wire::PathChallenge(v));
                } else {
                    out.push(Wire::PathResponse(v));
                }
            }
            other => panic!(
                "the core emitted frame type {other:#x}, which this decoder \
                 does not know — if this is a frame the core legitimately \
                 emits, this decoder has aged out and the arm belongs here, \
                 not in the caller"
            ),
        }
    }
    out
}

// ── encoders, for the frames the core has no verb to produce ───────────

pub(crate) fn put(out: &mut Vec<u8>, v: u64) {
    varint::encode(VarInt::new(v).expect("fits the 62-bit space"), out);
}

/// A STREAM frame with explicit OFF and LEN — the form that can sit
/// anywhere in a packet.
pub(crate) fn stream_frame(id: u64, offset: u64, data: &[u8], fin: bool) -> Vec<u8> {
    let mut f = Vec::new();
    let mut ty = FRAME_STREAM_BASE | STREAM_OFF | STREAM_LEN;
    if fin {
        ty |= STREAM_FIN;
    }
    put(&mut f, ty);
    put(&mut f, id);
    put(&mut f, offset);
    put(&mut f, data.len() as u64);
    f.extend_from_slice(data);
    f
}

pub(crate) fn reset_frame(id: u64, code: u64, final_size: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, FRAME_RESET_STREAM);
    put(&mut f, id);
    put(&mut f, code);
    put(&mut f, final_size);
    f
}

pub(crate) fn max_stream_data_frame(id: u64, max: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, FRAME_MAX_STREAM_DATA);
    put(&mut f, id);
    put(&mut f, max);
    f
}

pub(crate) fn max_data_frame(max: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, FRAME_MAX_DATA);
    put(&mut f, max);
    f
}

// ── raw path frame builders ─────────────────────────────────────────────

/// The `0x1a` PATH_CHALLENGE, as raw plaintext bytes.
///
/// Nine bytes, fixed: one type byte (the code is < 64, so its varint is
/// one byte) and eight opaque bytes with no length prefix.
pub(crate) fn path_challenge_frame(v: [u8; 8]) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, WIRE_PATH_CHALLENGE);
    f.extend_from_slice(&v);
    f
}

/// The `0x1b` PATH_RESPONSE, as raw plaintext bytes.
pub(crate) fn path_response_frame(v: [u8; 8]) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, WIRE_PATH_RESPONSE);
    f.extend_from_slice(&v);
    f
}

/// A path frame with a **deliberately wrong body length**, for the one
/// structural error a path frame has and for boundary tests on both sides.
///
/// `body` is written verbatim after the type byte, so `len != 8` produces
/// exactly the malformed frame: fewer than 8 bytes remaining in the
/// plaintext after the type byte is the **only** structural error either
/// frame has.
///
/// **Why this exists rather than a `Vec<u8>` literal in the test**: the
/// nine-byte encoding is the thing under test, so a test that hand-rolls
/// the bytes and gets the type varint wrong fails for the wrong reason.
pub(crate) fn path_frame_with_body(ty: u64, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, ty);
    f.extend_from_slice(body);
    f
}

pub(crate) fn max_streams_uni_frame(max: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, FRAME_MAX_STREAMS_UNI);
    put(&mut f, max);
    f
}

pub(crate) fn max_streams_bidi_frame(max: u64) -> Vec<u8> {
    let mut f = Vec::new();
    put(&mut f, FRAME_MAX_STREAMS_BIDI);
    put(&mut f, max);
    f
}

// ── stream ids, computed here rather than through the implementation ──

/// The stream id encoding, written out so a swapped bit is a test failure
/// and not a shared mistake: `index << 2 | dir_bit << 1 | opener_bit`, where
/// `0x01` is 0 for the connection **initiator** and `0x02` is 0 for
/// **bidirectional**.
pub(crate) fn raw_id(index: u64, dir: Dir, opened_by_initiator: bool) -> u64 {
    let dir_bit = match dir {
        Dir::Bi => 0,
        Dir::Uni => 0x02,
    };
    let opener_bit = u64::from(!opened_by_initiator);
    (index << 2) | dir_bit | opener_bit
}

// ═══════════════════════════════════════════════════════════════════════
// Handshake, shared by both fixtures
// ═══════════════════════════════════════════════════════════════════════

pub(crate) const A_INDEX: u32 = 0x1111_1111;
pub(crate) const B_INDEX: u32 = 0x2222_2222;

pub(crate) fn v4(a: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)), port)
}

pub(crate) fn a_addr() -> SocketAddr {
    v4(1, 1)
}

pub(crate) fn b_addr() -> SocketAddr {
    v4(2, 2)
}

pub(crate) fn t0() -> Instant {
    Instant::now()
}

/// One complete IK handshake into **two** `EstablishedSession`s.
///
/// Both halves are kept, rather than one being wrapped in a raw `Peer`.
pub(crate) fn handshake_pair() -> (EstablishedSession<Suite>, EstablishedSession<Suite>) {
    let epoch = NonZeroU64::new(REKEY_EPOCH_MSGS).expect("REKEY_EPOCH_MSGS is nonzero");

    let a: Id = CountingIdentity::seeded([7u8; 32]);
    let b: Id = CountingIdentity::seeded([9u8; 32]);
    let b_pub = *b.public_static();

    let (ap, ask) = a.open().expect("identity opens");
    let (bp, bsk) = b.open().expect("identity opens");

    let init = <Suite as crate::packet::HandshakeSteps<_>>::initiator(ap, PROLOGUE, b_pub);
    let (msg1, sent) = <Suite as crate::packet::HandshakeSteps<_>>::write_msg1(
        init,
        ask,
        &(),
        &[0u8; crate::constants::MSG1_PAYLOAD_LEN],
    )
    .expect("msg1");

    let resp = <Suite as crate::packet::HandshakeSteps<_>>::responder(bp, PROLOGUE, bsk)
        .expect("responder");
    let (_claimed, mid) = <Suite as crate::packet::HandshakeSteps<_>>::read_msg1_intro(resp, &msg1)
        .expect("msg1 intro");
    let (_payload, read) =
        <Suite as crate::packet::HandshakeSteps<_>>::complete(mid, &()).expect("complete");
    let (msg2, b_transport) =
        <Suite as crate::packet::HandshakeSteps<_>>::write_msg2(read).expect("msg2");
    let a_transport =
        <Suite as crate::packet::HandshakeSteps<_>>::read_msg2(sent, &msg2).expect("read msg2");

    let (a_seal, a_open) = <Suite as Handshake>::into_datagram(a_transport, epoch);
    let (b_seal, b_open) = <Suite as Handshake>::into_datagram(b_transport, epoch);

    (
        EstablishedSession {
            seal: a_seal,
            open: a_open,
            our_index: A_INDEX,
            peer_index: B_INDEX,
            anchor: b_addr(),
        },
        EstablishedSession {
            seal: b_seal,
            open: b_open,
            our_index: B_INDEX,
            peer_index: A_INDEX,
            anchor: a_addr(),
        },
    )
}

// ═══════════════════════════════════════════════════════════════════════
// Drain bookkeeping
// ═══════════════════════════════════════════════════════════════════════

/// Everything one `poll_output()` loop produced, plus its deadline.
///
/// A `Vec` rather than a match-one-at-a-time loop because the core's
/// **generation order** of outputs is part of its contract.
#[derive(Debug, Default, Clone)]
pub(crate) struct Drained {
    pub(crate) outs: Vec<ConnOutput>,
    pub(crate) deadline: Option<Instant>,
}

impl Drained {
    pub(crate) fn transmits(&self) -> Vec<Transmit> {
        self.outs
            .iter()
            .filter_map(|o| match o {
                ConnOutput::Transmit(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    /// How many events satisfy `f`. Count assertions pin exact event
    /// counts: "six events", not "an event".
    pub(crate) fn count_events(&self, f: impl Fn(&ConnEvent) -> bool) -> usize {
        self.outs
            .iter()
            .filter(|o| matches!(o, ConnOutput::Event(e) if f(e)))
            .count()
    }

    pub(crate) fn closed(&self) -> Option<ConnectionLost> {
        self.outs.iter().find_map(|o| match o {
            ConnOutput::Event(ConnEvent::Closed(l)) => Some(l.clone()),
            _ => None,
        })
    }

    pub(crate) fn position(&self, f: impl Fn(&ConnOutput) -> bool) -> Option<usize> {
        self.outs.iter().position(f)
    }
}

pub(crate) fn drain(conn: &mut Connection<Suite>) -> Drained {
    let mut d = Drained::default();
    for _ in 0..200_000 {
        match conn.poll_output() {
            ConnOutput::Timeout(t) => {
                d.deadline = t;
                return d;
            }
            other => d.outs.push(other),
        }
    }
    panic!("poll_output() did not reach the terminal Timeout");
}

// ═══════════════════════════════════════════════════════════════════════
// Fixture 1 — two cores
// ═══════════════════════════════════════════════════════════════════════

/// Two real `Connection` cores and the wire between them.
///
/// `a` is the connection **initiator** (opener bit 0), `b` the acceptor.
/// Both are created by `connecting()` and installed through
/// `handle_endpoint_event`, so neither can distinguish itself by its
/// constructor — which is exactly the state stream-id parity has to
/// survive.
pub(crate) struct Pair {
    pub(crate) a: Connection<Suite>,
    pub(crate) b: Connection<Suite>,
    /// Datagrams A produced that have not been handed to B, and vice
    /// versa. Held so a test can withhold one stream's packets.
    pub(crate) a_to_b: Vec<Vec<u8>>,
    pub(crate) b_to_a: Vec<Vec<u8>>,
}

impl Pair {
    /// Both cores installed at `now`.
    pub(crate) fn installed_at(now: Instant) -> Self {
        let (sa, sb) = handshake_pair();
        let mut a = Connection::connecting([0x5au8; 32]);
        let mut b = Connection::connecting([0xa5u8; 32]);
        a.handle_endpoint_event(
            now,
            Install {
                session: sa,
                role: Role::Initiator,
                anchor_from_msg1: false,
            },
        );
        b.handle_endpoint_event(
            now,
            Install {
                session: sb,
                role: Role::Responder,
                anchor_from_msg1: false,
            },
        );
        let mut p = Self {
            a,
            b,
            a_to_b: Vec::new(),
            b_to_a: Vec::new(),
        };
        // Discard the two `Established` drains so a test's first drain is
        // its own.
        let _ = p.drain_a();
        let _ = p.drain_b();
        p
    }

    /// Both cores created but **neither installed** — the early-send
    /// state.
    pub(crate) fn unestablished() -> Self {
        Self {
            a: Connection::connecting([0x5au8; 32]),
            b: Connection::connecting([0xa5u8; 32]),
            a_to_b: Vec::new(),
            b_to_a: Vec::new(),
        }
    }

    pub(crate) fn install(&mut self, now: Instant) {
        let (sa, sb) = handshake_pair();
        self.a.handle_endpoint_event(
            now,
            Install {
                session: sa,
                role: Role::Initiator,
                anchor_from_msg1: false,
            },
        );
        self.b.handle_endpoint_event(
            now,
            Install {
                session: sb,
                role: Role::Responder,
                anchor_from_msg1: false,
            },
        );
    }

    /// Drain A, queueing whatever it wants sent.
    pub(crate) fn drain_a(&mut self) -> Drained {
        let d = drain(&mut self.a);
        for t in d.transmits() {
            self.a_to_b.push(t.data);
        }
        d
    }

    pub(crate) fn drain_b(&mut self) -> Drained {
        let d = drain(&mut self.b);
        for t in d.transmits() {
            self.b_to_a.push(t.data);
        }
        d
    }

    /// Hand every queued A→B datagram to B, in order, and drain B.
    pub(crate) fn flush_a_to_b(&mut self, now: Instant) -> Drained {
        self.flush_a_to_b_from(now, a_addr())
    }

    /// [`flush_a_to_b`](Pair::flush_a_to_b) with an explicit source
    /// address — **the core-level way to drive roaming**.
    ///
    /// A roam is an authenticated, fresh, window-marked Data packet whose
    /// source differs from the session's current endpoint. At the core there
    /// is no socket, so the source is simply the address handed to
    /// `handle_datagram`: passing a different one **is** the peer having
    /// moved. `FlakyWire::rebind` is the shell-level counterpart; this is the
    /// sans-io one, and it is the cheaper of the two for pinning what the core
    /// does.
    ///
    /// The packets are genuine — sealed by A, so authenticated and
    /// window-fresh. That matters: a replayed packet never causes a roam, so a
    /// roam test built by replaying captured bytes from a new address pins the
    /// *rejection*, not the roam.
    pub(crate) fn flush_a_to_b_from(&mut self, now: Instant, src: SocketAddr) -> Drained {
        let queued = std::mem::take(&mut self.a_to_b);
        let mut all = Drained::default();
        for dgram in queued {
            self.b.handle_datagram(now, src, &dgram);
            let d = self.drain_b();
            all.outs.extend(d.outs);
            all.deadline = d.deadline;
        }
        all
    }

    pub(crate) fn flush_b_to_a(&mut self, now: Instant) -> Drained {
        self.flush_b_to_a_from(now, b_addr())
    }

    /// [`flush_b_to_a`](Pair::flush_b_to_a) with an explicit source.
    /// See [`flush_a_to_b_from`](Pair::flush_a_to_b_from).
    pub(crate) fn flush_b_to_a_from(&mut self, now: Instant, src: SocketAddr) -> Drained {
        let queued = std::mem::take(&mut self.b_to_a);
        let mut all = Drained::default();
        for dgram in queued {
            self.a.handle_datagram(now, src, &dgram);
            let d = self.drain_a();
            all.outs.extend(d.outs);
            all.deadline = d.deadline;
        }
        all
    }

    /// Drain both and move everything both ways until the wire is quiet,
    /// accumulating every output each side produced.
    pub(crate) fn pump(&mut self, now: Instant) -> (Drained, Drained) {
        self.pump_from(now, a_addr(), b_addr())
    }

    /// [`pump`](Pair::pump) with explicit source addresses for each
    /// direction.
    ///
    /// # Why this is needed and `pump` is not enough
    ///
    /// `Pair` must express *"advance one side's timers **and** deliver from
    /// a chosen address"*. The two halves live in different methods and
    /// neither does the other's job:
    ///
    /// - [`pump`](Pair::pump) drives `handle_timeout` on both cores, but
    ///   hard-codes [`a_addr`]/[`b_addr`] through
    ///   [`flush_a_to_b`](Pair::flush_a_to_b), so a **roamed** peer's
    ///   packets arrive from the address it has already left.
    /// - [`flush_a_to_b_from`](Pair::flush_a_to_b_from) sets the address
    ///   but never calls `handle_timeout`, so nothing that is owed *by a
    ///   timer* — a keepalive, a PTO probe, a re-offered `PATH_CHALLENGE` —
    ///   is ever built.
    ///
    /// A connection that has roamed is under an amplification budget, and
    /// every interesting thing it does after the roam is timer driven. Without
    /// this method a test roams A to `c_addr`, calls `pump`, and the core it
    /// is testing sees a *second* roam back to `a_addr` on the next packet —
    /// so the budget re-arms, a fresh challenge is drawn, and the assertion
    /// fails for a reason the test never intended to exercise.
    ///
    /// `a_src` is where **A's** packets appear to come from, as seen by B;
    /// `b_src` likewise for B's, as seen by A.
    pub(crate) fn pump_from(
        &mut self,
        now: Instant,
        a_src: SocketAddr,
        b_src: SocketAddr,
    ) -> (Drained, Drained) {
        let mut da = Drained::default();
        let mut db = Drained::default();
        for _ in 0..4096 {
            // Both sides get an instant every round: a core that owes a
            // credit frame because of a `read()` has no `now` of its own
            // to seal it with. See `tick`.
            self.a.handle_timeout(now);
            self.b.handle_timeout(now);
            let d = self.drain_a();
            da.outs.extend(d.outs);
            let d = self.drain_b();
            db.outs.extend(d.outs);
            if self.a_to_b.is_empty() && self.b_to_a.is_empty() {
                return (da, db);
            }
            let d = self.flush_a_to_b_from(now, a_src);
            db.outs.extend(d.outs);
            let d = self.flush_b_to_a_from(now, b_src);
            da.outs.extend(d.outs);
        }
        panic!("the two cores never went quiet");
    }

    /// One round of [`pump_from`](Pair::pump_from), never more.
    ///
    /// **`pump_from` loops to quiescence, which is wrong for anything that
    /// asserts about *ordering*.** The send priority list and the packing
    /// order are statements about **one pass** of the send pump: a fixture
    /// that runs the pump to a fixed point observes the union of every pass
    /// and can no longer see which output a scarce budget admitted *first*.
    /// Per-pass coalescing is likewise not assertable through `pump_from`.
    ///
    /// Returns `(A's outputs, B's outputs)` from the single round.
    pub(crate) fn step_from(
        &mut self,
        now: Instant,
        a_src: SocketAddr,
        b_src: SocketAddr,
    ) -> (Drained, Drained) {
        self.a.handle_timeout(now);
        self.b.handle_timeout(now);
        let mut da = self.drain_a();
        let mut db = self.drain_b();
        let d = self.flush_a_to_b_from(now, a_src);
        db.outs.extend(d.outs);
        let d = self.flush_b_to_a_from(now, b_src);
        da.outs.extend(d.outs);
        (da, db)
    }
}

/// Write all of `data`, returning how many times `write` reported
/// **blocked** (`Ok(0)`).
///
/// The guard turns "blocked with credit available" into a named panic
/// rather than a CI hang.
pub(crate) fn write_all(
    conn: &mut Connection<Suite>,
    now: Instant,
    r: StreamRef,
    data: &[u8],
) -> usize {
    let mut sent = 0usize;
    let mut blocked = 0usize;
    while sent < data.len() {
        match conn
            .write(now, r, &data[sent..])
            .expect("write must not error")
        {
            0 => {
                blocked += 1;
                assert!(
                    blocked <= 1000,
                    "write stayed blocked after {sent} of {} bytes",
                    data.len()
                );
            }
            n => sent += n,
        }
    }
    blocked
}

/// Write until `write` first reports blocked, returning the byte count at
/// which it blocked.
///
/// **The byte count is the assertion**: "it blocks eventually" is
/// true of a build that grants nothing and of a build that grants
/// everything on a different schedule.
pub(crate) fn write_until_blocked(conn: &mut Connection<Suite>, now: Instant, r: StreamRef) -> u64 {
    let chunk = vec![0u8; 4096];
    let mut sent = 0u64;
    for _ in 0..100_000 {
        match conn.write(now, r, &chunk).expect("write must not error") {
            0 => return sent,
            n => sent += n as u64,
        }
    }
    panic!("write never blocked after {sent} bytes");
}

/// Drain everything currently readable. Returns the bytes and whether
/// end-of-stream was observed.
pub(crate) fn read_available(
    conn: &mut Connection<Suite>,
    now: Instant,
    r: StreamRef,
) -> (Vec<u8>, bool) {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    for _ in 0..100_000 {
        match conn.read(now, r, &mut buf).expect("read must not error") {
            None => return (got, true),
            Some(0) => return (got, false),
            Some(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    panic!("read never settled");
}

/// Hand the core an `Instant` without asking it to do anything else.
///
/// A read that crosses the re-grant trigger owes a MAX_STREAM_DATA or
/// MAX_DATA, because *consumption* is what advances credit. `read()` takes
/// an instant and pumps, so the frame is sealed in that call.
///
/// Tests that expect a credit frame **after a read** still hand the core an
/// instant through this first, so they hold even for a core that defers the
/// seal to the next call carrying an instant, rather than passing vacuously
/// under one of the two designs.
pub(crate) fn tick(conn: &mut Connection<Suite>, now: Instant) {
    conn.handle_timeout(now);
}

/// Claim every currently-claimable stream in `dir`, sorted by wire id.
///
/// Deliberately **not** assuming a claim order: `accept(dir)` returns one
/// stream per call and promises no order, and only the event *count* is
/// fixed. Sorting asserts the claimable **set**, which is the property the
/// API states.
pub(crate) fn accept_all(conn: &mut Connection<Suite>, dir: Dir) -> Vec<(u64, StreamRef)> {
    let mut out = Vec::new();
    while let Some(r) = conn.accept(dir) {
        let id = conn
            .stream_id(r)
            .expect("a peer-opened stream exists only after establishment")
            .as_u64();
        out.push((id, r));
        assert!(
            out.len() <= 4096,
            "accept() never stopped returning streams"
        );
    }
    out.sort_by_key(|(id, _)| *id);
    out
}

/// Read **exactly** `want` bytes, no more, so a credit trigger can be
/// approached one byte at a time.
pub(crate) fn read_exactly(
    conn: &mut Connection<Suite>,
    now: Instant,
    r: StreamRef,
    want: usize,
) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; want];
    while got.len() < want {
        let room = want - got.len();
        match conn
            .read(now, r, &mut buf[..room])
            .expect("read must not error")
        {
            None => panic!("end of stream after {} of {want} bytes", got.len()),
            Some(0) => panic!("no data after {} of {want} bytes", got.len()),
            Some(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

impl Solo {
    /// Deliver `len` bytes of ramp payload on `id` starting at `offset`,
    /// one packet-sized STREAM frame at a time, FIN on the last if asked.
    ///
    /// Returns every output the core produced across the whole delivery.
    pub(crate) fn deliver_stream_bytes(
        &mut self,
        now: Instant,
        id: u64,
        offset: u64,
        len: usize,
        fin: bool,
    ) -> Drained {
        pub(crate) const CHUNK: usize = 1024;
        let payload = ramp(offset as usize, len);
        let mut all = Drained::default();
        let mut at = 0usize;
        while at < len {
            let n = CHUNK.min(len - at);
            let last = at + n == len;
            let f = stream_frame(id, offset + at as u64, &payload[at..at + n], fin && last);
            let d = self.deliver(now, &f);
            all.outs.extend(d.outs);
            all.deadline = d.deadline;
            at += n;
        }
        if len == 0 && fin {
            let d = self.deliver(now, &stream_frame(id, offset, &[], true));
            all.outs.extend(d.outs);
        }
        all
    }

    /// Deliver many small frames, packing as many as fit into each
    /// plaintext. Used where the *count* of frames is the point
    /// and one packet each would be a thousand AEAD operations.
    pub(crate) fn deliver_packed(&mut self, now: Instant, frames: &[Vec<u8>]) -> Drained {
        let mut all = Drained::default();
        let mut pt: Vec<u8> = Vec::new();
        for f in frames {
            if !pt.is_empty() && pt.len() + f.len() > MAX_PLAINTEXT {
                let d = self.deliver(now, &pt);
                all.outs.extend(d.outs);
                all.deadline = d.deadline;
                pt.clear();
            }
            pt.extend_from_slice(f);
        }
        if !pt.is_empty() {
            let d = self.deliver(now, &pt);
            all.outs.extend(d.outs);
            all.deadline = d.deadline;
        }
        all
    }
}
pub(crate) struct RawPeer {
    pub(crate) seal: <Suite as SessionKeys>::Seal,
    pub(crate) open: <Suite as SessionKeys>::Open,
    /// The peer's own index — what the core under test addresses.
    pub(crate) our_index: u32,
    /// The core-under-test's index — what we address.
    pub(crate) peer_index: u32,
}

impl RawPeer {
    pub(crate) fn from_session(s: EstablishedSession<Suite>) -> Self {
        Self {
            seal: s.seal,
            open: s.open,
            our_index: s.our_index,
            peer_index: s.peer_index,
        }
    }

    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let counter = self.seal.next_counter();
        let mut dgram = data_header(self.peer_index, counter);
        let mut body = vec![0u8; plaintext.len() + crate::constants::AEAD_TAG_LEN];
        let (_got, n) = self
            .seal
            .encrypt_next(&dgram, plaintext, &mut body)
            .expect("peer seal");
        body.truncate(n);
        dgram.extend_from_slice(&body);
        dgram
    }

    pub(crate) fn open_dgram(&mut self, dgram: &[u8]) -> Vec<u8> {
        let (header, body) = dgram.split_at(DATA_HEADER_LEN);
        assert_eq!(header[0], PKT_DATA, "packet type");
        assert_eq!(header[1], VERSION, "version");
        assert_eq!(
            u32::from_le_bytes(header[2..6].try_into().unwrap()),
            self.our_index,
            "receiver_index routes to the peer"
        );
        let counter = u64::from_le_bytes(header[6..14].try_into().unwrap());
        let mut out = vec![0u8; body.len()];
        let n = self
            .open
            .decrypt_at(counter, header, body, &mut out)
            .expect("the packet must open");
        out.truncate(n);
        out
    }
}

pub(crate) fn data_header(receiver_index: u32, counter: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(DATA_HEADER_LEN);
    h.push(PKT_DATA);
    h.push(VERSION);
    h.extend_from_slice(&receiver_index.to_le_bytes());
    h.extend_from_slice(&counter.to_le_bytes());
    h
}

/// One core under test with a raw peer.
///
/// The core under test is the **responder**, so the raw peer is the
/// connection initiator: peer-opened streams carry opener bit 0, and the
/// core's own uni space is `index << 2 | 0x03` — the space the peer may
/// never send STREAM on.
pub(crate) struct Solo {
    pub(crate) conn: Connection<Suite>,
    pub(crate) peer: RawPeer,
}

impl Solo {
    /// A core that has **not** yet been installed, with the two halves of
    /// the session that will install it.
    ///
    /// Such a core is writable and nothing it writes can be sealed until
    /// the session exists, so writes to two streams both stay pending —
    /// which is the only way to put two streams into one fill pass.
    pub(crate) fn connecting() -> (
        Connection<Suite>,
        EstablishedSession<Suite>,
        EstablishedSession<Suite>,
    ) {
        let (sa, sb) = handshake_pair();
        (Connection::connecting([0xa5u8; 32]), sa, sb)
    }

    /// Wrap an already-installed core and its peer half.
    pub(crate) fn around(conn: Connection<Suite>, peer: EstablishedSession<Suite>) -> Self {
        Self {
            conn,
            peer: RawPeer::from_session(peer),
        }
    }

    pub(crate) fn installed_at(now: Instant) -> Self {
        Self::installed_with(now, false)
    }

    /// [`installed_at`](Solo::installed_at) with the amplification budget
    /// **armed**, as an endpoint anchoring at a msg1 source installs it.
    ///
    /// The plain constructor installs a `Role::Responder` core with the
    /// budget **validated**, which is a synthesis no production path
    /// produces — a real responder is always msg1-anchored. It stays the
    /// default because many core tests use it to drive multi-packet flows,
    /// and a 588-byte cap would throttle them for a reason their subject
    /// has nothing to do with. The choice is explicit rather than inferred
    /// from the role, exactly so that this fixture can make it.
    pub(crate) fn installed_from_msg1_at(now: Instant) -> Self {
        Self::installed_with(now, true)
    }

    fn installed_with(now: Instant, anchor_from_msg1: bool) -> Self {
        let (sa, sb) = handshake_pair();
        let mut conn = Connection::connecting([0xa5u8; 32]);
        conn.handle_endpoint_event(
            now,
            Install {
                session: sb,
                role: Role::Responder,
                anchor_from_msg1,
            },
        );
        let _ = drain(&mut conn);
        Self {
            conn,
            peer: RawPeer::from_session(sa),
        }
    }

    /// Seal `frames` as the peer, feed it, drain.
    pub(crate) fn deliver(&mut self, now: Instant, frames: &[u8]) -> Drained {
        self.deliver_from(now, a_addr(), frames)
    }

    /// [`deliver`](Solo::deliver) from an explicit source address — the
    /// one-sided way to roam the connection under test.
    ///
    /// The packet is sealed by the real peer session, so it is
    /// authenticated and window-fresh; only its *source* differs. That is
    /// exactly the roam predicate, and it is the whole of a roam at core
    /// level.
    ///
    /// Note what this does **not** do: it does not re-home anything by
    /// itself if the frames fail to authenticate, and a replay is rejected
    /// outright. A test that roams by re-sending bytes the tap
    /// already saw pins the replay window, not the roam.
    pub(crate) fn deliver_from(&mut self, now: Instant, src: SocketAddr, frames: &[u8]) -> Drained {
        let dgram = self.peer.seal(frames);
        self.conn.handle_datagram(now, src, &dgram);
        drain(&mut self.conn)
    }

    /// Decode every datagram a drain produced into one flat frame list.
    pub(crate) fn drain_frames(&mut self, d: &Drained) -> Vec<Wire> {
        self.packets(d).into_iter().flatten().collect()
    }

    /// The same, kept **per packet** — the packing rules are
    /// statements about one packet and are unassertable once flattened.
    pub(crate) fn packets(&mut self, d: &Drained) -> Vec<Vec<Wire>> {
        d.transmits()
            .iter()
            .map(|t| {
                let pt = self.peer.open_dgram(&t.data);
                parse_frames(&pt)
            })
            .collect()
    }

    /// A peer-opened **uni** stream's wire id (opener = initiator = 0,
    /// dir = uni = 1).
    pub(crate) fn peer_uni(index: u64) -> u64 {
        raw_id(index, Dir::Uni, true)
    }

    /// A peer-opened **bidi** stream's wire id.
    pub(crate) fn peer_bidi(index: u64) -> u64 {
        raw_id(index, Dir::Bi, true)
    }

    /// A stream **we** opened in our own uni space — the peer may never
    /// send STREAM or RESET_STREAM on it.
    pub(crate) fn our_uni(index: u64) -> u64 {
        raw_id(index, Dir::Uni, false)
    }
}

/// A payload whose every byte is a function of its offset, so an
/// off-by-`n` shift is visible and a `0xAA`-fill is not.
pub(crate) fn ramp(offset: usize, len: usize) -> Vec<u8> {
    (offset..offset + len).map(|i| (i % 251) as u8).collect()
}

/// Assert the connection died locally with `code`, sending the peer a
/// CLOSE carrying the same code.
///
/// Both halves, because a build that surfaces the right `ConnectionLost`
/// and puts a different code on the wire is exactly what Appendix B and a
/// peer's operator would see differently.
pub(crate) fn assert_violation(d: &Drained, frames: &[Wire], code: u64) {
    assert_eq!(
        d.closed(),
        Some(ConnectionLost::ProtocolViolation { code }),
        "the violation surfaces as ProtocolViolation with its code"
    );
    let closes: Vec<u64> = frames
        .iter()
        .filter_map(|f| match f {
            Wire::Close { code, .. } => Some(*code),
            _ => None,
        })
        .collect();
    assert_eq!(
        closes,
        vec![code],
        "exactly one CLOSE, carrying the same code the peer reads"
    );
}

/// Assert the connection is still live — no `Closed`, nothing on the wire
/// that says otherwise.
pub(crate) fn assert_alive(d: &Drained) {
    assert_eq!(
        d.closed(),
        None,
        "the connection must survive this: {:?}",
        d.outs
    );
}
