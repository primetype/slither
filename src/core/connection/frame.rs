//! The frame layer (`docs/spec/08-frames.md`): the codec, the table, and the
//! packing order.
//!
//! This is the *inner* wire. The outer packet is [`crate::packet`];
//! everything here lives inside a sealed Data packet's plaintext, which the
//! AEAD has already authenticated and whose exact length the AEAD supplies
//! (FR-2 — there is no packet-level length prefix).
//!
//! # The classifiers cover the whole table
//!
//! The **classifiers** ([`is_ack_eliciting`], [`retransmission`]) cover all
//! fourteen rows of the frame table (FR-3), including any type the parser
//! does not build. That keeps them independently testable: a classifier
//! restricted to the frames the parser builds would be correct by accident.
//!
//! PADDING is not optional: an unrecognised type is a `PROTOCOL_VIOLATION`
//! kill (FR-2), and any number of PADDING frames may appear anywhere, so a
//! codec without it would kill a connection on a legal packet.
//!
//! # Parse-then-apply is literal
//!
//! The whole plaintext is parsed first, then applied (FR-2). [`parse`]
//! returns a `Vec<Frame>` and applies nothing. A streaming
//! parse-and-apply loop would pass every test that only checks "an unknown
//! type produces `ProtocolViolation`", and would differ observably on a
//! plaintext of `[valid CLOSE][unknown type]`: the correct implementation
//! surfaces `ProtocolViolation`, the streaming one surfaces `PeerClosed`.

use std::ops::RangeInclusive;

use crate::constants;
use crate::varint::{self, VarInt};

use super::stream_id::StreamId;

/// The round-robin quantum: one quantum per stream per fill pass, its size
/// implementation-defined (`docs/spec/08-frames.md` FR-6).
///
/// It lives here and **not** in [`crate::constants`] on purpose: a value in
/// that table is asserted by the constants tests, which would turn an
/// implementation-defined choice into a wire pin by accident. 1 KiB is a
/// little under one packet's plaintext, so a single stream still fills a
/// packet in one pass while two streams alternate within one.
pub(super) const STREAM_FILL_QUANTUM: usize = 1024;

// The conforming-frame hypothesis, guarded where it can drift: this
// sender must fill frames at least as large as the minimum its own
// receiver's credit-derived reassembly ceiling assumes conforming
// (`REASSEMBLY_MIN_CONFORMING_FRAME`). Lowering this quantum below that
// constant would silently carry this sender's own saturating streams
// outside the reassembly guarantee — this assertion makes that a compile
// error instead.
const _: () =
    assert!(STREAM_FILL_QUANTUM as u64 >= crate::constants::REASSEMBLY_MIN_CONFORMING_FRAME);

/// The fixed body width for `PATH_CHALLENGE`/`PATH_RESPONSE`: **eight
/// opaque bytes, not a varint** (`docs/spec/08-frames.md` FR-4).
///
/// It lives here rather than in [`crate::constants`] for the opposite reason
/// to [`STREAM_FILL_QUANTUM`]: this one *is* wire, and it is already pinned
/// by a const assertion and by the frame's own round-trip tests. A second name for it in the constants
/// table would be a second place to change it.
pub(super) const PATH_CHALLENGE_LEN: usize = 8;

/// A parsed frame (`docs/spec/08-frames.md` FR-3, FR-4).
///
/// A variant is a claim that the layer can produce and consume the thing,
/// so a type this build does not implement is **absent rather than
/// stubbed**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Frame {
    /// `0x00` — a single byte, no fields, any number anywhere.
    Padding,
    /// `0x01` — the type byte alone. Ack-eliciting.
    Ping,
    /// `0x02` — an acknowledgement.
    Ack(Ack),
    /// `0x04` — abrupt abandonment of a send half.
    ResetStream(ResetStream),
    /// `0x08`–`0x0f` — a labelled byte range.
    Stream(Stream),
    /// `0x10` — a connection-level credit grant.
    MaxData(u64),
    /// `0x11` — a stream-level credit grant.
    MaxStreamData(MaxStreamData),
    /// `0x12` — the cumulative bidirectional stream allowance.
    MaxStreamsBidi(u64),
    /// `0x13` — the cumulative unidirectional stream allowance.
    MaxStreamsUni(u64),
    /// `0x1a` — a return-routability challenge, eight opaque bytes.
    /// Ack-eliciting.
    PathChallenge([u8; 8]),
    /// `0x1b` — `0x1a`'s eight bytes, echoed verbatim. Ack-eliciting.
    PathResponse([u8; 8]),
    /// `0x1c` — the teardown signal.
    Close(Close),
    /// `0x30`/`0x31` — an unreliable payload.
    Datagram(Datagram),
}

impl Frame {
    /// This frame's type code.
    pub(crate) fn type_code(&self) -> u64 {
        match self {
            Frame::Padding => constants::FRAME_PADDING,
            Frame::Ping => constants::FRAME_PING,
            Frame::Ack(_) => constants::FRAME_ACK,
            Frame::ResetStream(_) => constants::FRAME_RESET_STREAM,
            Frame::Stream(stream) => stream.type_code(),
            Frame::MaxData(_) => constants::FRAME_MAX_DATA,
            Frame::MaxStreamData(_) => constants::FRAME_MAX_STREAM_DATA,
            Frame::MaxStreamsBidi(_) => constants::FRAME_MAX_STREAMS_BIDI,
            Frame::MaxStreamsUni(_) => constants::FRAME_MAX_STREAMS_UNI,
            Frame::PathChallenge(_) => constants::FRAME_PATH_CHALLENGE,
            Frame::PathResponse(_) => constants::FRAME_PATH_RESPONSE,
            Frame::Close(_) => constants::FRAME_CLOSE,
            Frame::Datagram(datagram) => datagram.type_code(),
        }
    }

    /// Whether this frame is ack-eliciting.
    pub(crate) fn is_ack_eliciting(&self) -> bool {
        is_ack_eliciting(self.type_code())
    }

    /// The encoded length in bytes, type code included.
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            Frame::Padding | Frame::Ping => 1,
            Frame::Ack(ack) => 1 + ack.body_len(),
            Frame::ResetStream(reset) => 1 + reset.body_len(),
            Frame::Stream(stream) => 1 + stream.body_len(),
            Frame::MaxData(max) | Frame::MaxStreamsBidi(max) | Frame::MaxStreamsUni(max) => {
                1 + varint_len(*max)
            }
            Frame::MaxStreamData(grant) => 1 + grant.body_len(),
            // Nine bytes, fixed: the one-byte type code
            // (both codes are far below 64) and eight opaque bytes
            // with no length prefix.
            Frame::PathChallenge(_) | Frame::PathResponse(_) => 1 + PATH_CHALLENGE_LEN,
            Frame::Close(close) => 1 + close.body_len(),
            Frame::Datagram(datagram) => 1 + datagram.body_len(),
        }
    }

    /// Whether this frame extends to the end of the plaintext — at most one
    /// per packet, in final position (`docs/spec/08-frames.md` FR-6).
    ///
    /// Two frame types can wear the form and [`Packing`] enforces the rule
    /// for both from here, which is why the check is a property of the
    /// **frame** and never of a fill loop: a duplicated check is the one
    /// that drifts.
    pub(crate) fn extends_to_end(&self) -> bool {
        match self {
            Frame::Stream(s) => !s.len_present,
            Frame::Datagram(d) => !d.len_present,
            _ => false,
        }
    }

    /// Append this frame's wire encoding to `out`.
    ///
    /// The type code is a varint like every other field, and every code in
    /// the frame table is below 64, so each occupies one byte.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        varint::encode(
            VarInt::new(self.type_code()).expect("§8.3's type codes are all far below 2⁶² − 1"),
            out,
        );
        match self {
            Frame::Padding | Frame::Ping => {}
            Frame::Ack(ack) => ack.encode_body(out),
            Frame::ResetStream(reset) => reset.encode_body(out),
            Frame::Stream(stream) => stream.encode_body(out),
            Frame::MaxData(max) | Frame::MaxStreamsBidi(max) | Frame::MaxStreamsUni(max) => {
                put_varint(*max, out)
            }
            Frame::MaxStreamData(grant) => grant.encode_body(out),
            Frame::PathChallenge(value) | Frame::PathResponse(value) => {
                out.extend_from_slice(value)
            }
            Frame::Close(close) => close.encode_body(out),
            Frame::Datagram(datagram) => datagram.encode_body(out),
        }
    }
}

/// A DATAGRAM frame — an unreliable payload, in its two forms.
///
/// `type(0x30) ‖ data(to the end of the plaintext)` or
/// `type(0x31) ‖ length ‖ data`.
///
/// **The `0x30` form is not an optimisation.** `MAX_DATAGRAM_PAYLOAD` is
/// 1169 = `MAX_PLAINTEXT` − 1 and is *defined by* that form
/// (`docs/spec/11-datagrams.md` DG-2): the same payload as `0x31` needs
/// `1 + 2 + 1169 = 1172` bytes and does not fit a packet at all, so a build
/// emitting only `0x31` can never send the maximum — and the failure is
/// silent, the datagram simply never fitting and eventually being evicted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Datagram {
    /// The payload.
    pub(crate) data: Vec<u8>,
    /// `false` ⇒ type `0x30`, no length field, **extends to the end of the
    /// plaintext and must be the packet's final frame**.
    /// `true` ⇒ type `0x31`, explicit varint length.
    pub(crate) len_present: bool,
}

impl Datagram {
    /// The type code, with the one flag bit applied.
    pub(crate) fn type_code(&self) -> u64 {
        if self.len_present {
            constants::FRAME_DATAGRAM_LEN
        } else {
            constants::FRAME_DATAGRAM
        }
    }

    fn body_len(&self) -> usize {
        if self.len_present {
            varint_len(self.data.len() as u64) + self.data.len()
        } else {
            self.data.len()
        }
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        if self.len_present {
            put_varint(self.data.len() as u64, out);
        }
        out.extend_from_slice(&self.data);
    }

    /// Parse a DATAGRAM body. `ty` carries the LEN bit.
    ///
    /// The structural error *"a `0x30` frame that is not the packet's final
    /// frame"* is **not decidable here** and is not
    /// attempted here: a `0x30` body consumes the remainder by definition,
    /// so after this returns the cursor is at the end and the loop
    /// terminates. See [`parse`] for where the check would have to live and
    /// why it is unreachable there too.
    fn parse_body(ty: u64, buf: &[u8]) -> Result<(Datagram, usize), Structural> {
        let len_present = ty == constants::FRAME_DATAGRAM_LEN;
        let mut cursor = Cursor::new(buf);
        let data = if len_present {
            let len = cursor.varint()?;
            let len = usize::try_from(len).map_err(|_| Structural::LengthOverrun)?;
            cursor.bytes(len)?.to_vec()
        } else {
            let rest = cursor.rest().to_vec();
            cursor.advance(rest.len());
            rest
        };
        Ok((Datagram { data, len_present }, cursor.consumed()))
    }
}

/// A RESET_STREAM frame: `type(0x04) ‖ stream_id ‖ error_code ‖ final_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResetStream {
    /// The stream being abandoned.
    pub(crate) id: StreamId,
    /// The application's error code.
    pub(crate) error_code: u64,
    /// The number of bytes the stream would have carried.
    pub(crate) final_size: u64,
}

impl ResetStream {
    fn body_len(&self) -> usize {
        varint_len(self.id.as_u64()) + varint_len(self.error_code) + varint_len(self.final_size)
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        put_varint(self.id.as_u64(), out);
        put_varint(self.error_code, out);
        put_varint(self.final_size, out);
    }

    fn parse_body(buf: &[u8]) -> Result<(ResetStream, usize), Structural> {
        let mut cursor = Cursor::new(buf);
        let id = StreamId::from_u64(cursor.varint()?);
        let error_code = cursor.varint()?;
        let final_size = cursor.varint()?;
        Ok((
            ResetStream {
                id,
                error_code,
                final_size,
            },
            cursor.consumed(),
        ))
    }
}

/// A STREAM frame — a labelled byte range.
///
/// The three flag bits are carried explicitly rather than derived, so a
/// parse-then-encode round trip is byte-identical for any frame a peer sent:
/// `OFF` with an offset of zero is legal and distinguishable from `¬OFF`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stream {
    /// The stream this range belongs to.
    pub(crate) id: StreamId,
    /// The offset of the first byte.
    pub(crate) offset: u64,
    /// Whether the `OFF` bit is set. Implied by `offset != 0`, but a sender
    /// may set it for offset zero.
    pub(crate) off_present: bool,
    /// Whether the `LEN` bit is set. When clear the data extends to the end
    /// of the plaintext.
    pub(crate) len_present: bool,
    /// FIN pins the final size as this frame's end offset.
    pub(crate) fin: bool,
    /// The bytes.
    pub(crate) data: Vec<u8>,
}

impl Stream {
    /// A frame this implementation emits: `LEN` always present, `OFF` only
    /// when it carries information.
    ///
    /// This implementation never emits the `¬LEN` form. The protocol bounds
    /// it (at most one per packet) rather than requiring it, and the one or
    /// two bytes it saves are not worth a stage-ordering hazard when a
    /// second frame type competes for the final position. [`Packing`] still
    /// enforces the rule.
    pub(crate) fn new(id: StreamId, offset: u64, data: Vec<u8>, fin: bool) -> Self {
        Self {
            id,
            offset,
            off_present: offset != 0,
            len_present: true,
            fin,
            data,
        }
    }

    /// The type code with the three flag bits applied.
    pub(crate) fn type_code(&self) -> u64 {
        let mut ty = constants::FRAME_STREAM_BASE;
        if self.off_present {
            ty |= constants::STREAM_OFF;
        }
        if self.len_present {
            ty |= constants::STREAM_LEN;
        }
        if self.fin {
            ty |= constants::STREAM_FIN;
        }
        ty
    }

    fn body_len(&self) -> usize {
        varint_len(self.id.as_u64())
            + if self.off_present {
                varint_len(self.offset)
            } else {
                0
            }
            + if self.len_present {
                varint_len(self.data.len() as u64)
            } else {
                0
            }
            + self.data.len()
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        put_varint(self.id.as_u64(), out);
        if self.off_present {
            put_varint(self.offset, out);
        }
        if self.len_present {
            put_varint(self.data.len() as u64, out);
        }
        out.extend_from_slice(&self.data);
    }

    /// Parse a STREAM body. `ty` carries the flags.
    fn parse_body(ty: u64, buf: &[u8]) -> Result<(Stream, usize), Structural> {
        let off_present = ty & constants::STREAM_OFF != 0;
        let len_present = ty & constants::STREAM_LEN != 0;
        let fin = ty & constants::STREAM_FIN != 0;

        let mut cursor = Cursor::new(buf);
        let id = StreamId::from_u64(cursor.varint()?);
        let offset = if off_present { cursor.varint()? } else { 0 };
        let data = if len_present {
            let len = cursor.varint()?;
            let len = usize::try_from(len).map_err(|_| Structural::LengthOverrun)?;
            cursor.bytes(len)?.to_vec()
        } else {
            // The data extends to the end of the plaintext, and the frame
            // must be the packet's final frame. Consuming the rest
            // is what makes the second clause hold by construction — see
            // this module's docs on the sender-side rule it really is.
            let rest = cursor.rest().to_vec();
            cursor.advance(rest.len());
            rest
        };

        // `offset + length` exceeding 2⁶² − 1 is structural. Every
        // downstream comparison is then inside the varint domain.
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= VarInt::MAX_VALUE)
            .ok_or(Structural::StreamOffsetOverflow)?;
        let _ = end;

        Ok((
            Stream {
                id,
                offset,
                off_present,
                len_present,
                fin,
                data,
            },
            cursor.consumed(),
        ))
    }
}

/// A MAX_STREAM_DATA frame: `type(0x11) ‖ stream_id ‖ max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MaxStreamData {
    /// The stream the grant applies to.
    pub(crate) id: StreamId,
    /// The absolute limit.
    pub(crate) max: u64,
}

impl MaxStreamData {
    fn body_len(&self) -> usize {
        varint_len(self.id.as_u64()) + varint_len(self.max)
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        put_varint(self.id.as_u64(), out);
        put_varint(self.max, out);
    }

    fn parse_body(buf: &[u8]) -> Result<(MaxStreamData, usize), Structural> {
        let mut cursor = Cursor::new(buf);
        let id = StreamId::from_u64(cursor.varint()?);
        let max = cursor.varint()?;
        Ok((MaxStreamData { id, max }, cursor.consumed()))
    }
}

/// An ACK frame, as its wire fields.
///
/// Held verbatim rather than as a decoded range set, so a round trip is
/// byte-identical. What an ACK means, when one is owed and how one is
/// derived from the receive window are the recovery layer's concern
/// (`docs/spec/12-recovery.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ack {
    /// The largest counter this ACK acknowledges.
    pub(crate) largest: u64,
    /// The delay between receiving `largest` and sending this ACK, in µs.
    pub(crate) ack_delay: u64,
    /// How many counters below `largest` the first range also covers.
    pub(crate) first_range: u64,
    /// Additional `(gap, range)` pairs, descending. At most
    /// [`MAX_ACK_RANGES`](crate::constants::MAX_ACK_RANGES).
    pub(crate) ranges: Vec<(u64, u64)>,
}

impl Ack {
    /// The acknowledged counter ranges, **newest-first, descending** —
    /// the order in which an ACK is constructed, read back.
    ///
    /// Only meaningful on an ACK that has been validated by [`parse`] or
    /// built from a validated window; [`Ack::validate`] is what excludes
    /// the descent below counter zero that would make this saturate.
    pub(crate) fn ranges_desc(&self) -> Vec<RangeInclusive<u64>> {
        let mut out = Vec::with_capacity(1 + self.ranges.len());
        let mut smallest = self.largest.saturating_sub(self.first_range);
        out.push(smallest..=self.largest);
        for (gap, range) in &self.ranges {
            let largest = smallest.saturating_sub(*gap).saturating_sub(2);
            smallest = largest.saturating_sub(*range);
            out.push(smallest..=largest);
        }
        out
    }

    /// The two structural error cases for ACK.
    ///
    /// *"`range_count` > `MAX_ACK_RANGES` (64); any range descending below
    /// counter zero."* The descent is QUIC's: each additional pair starts
    /// `gap + 2` below the previous range's smallest counter, so an
    /// underflow anywhere is the frame claiming counters that cannot exist.
    fn validate(&self) -> Result<(), Structural> {
        if self.ranges.len() > constants::MAX_ACK_RANGES {
            return Err(Structural::AckRangeCount(self.ranges.len() as u64));
        }
        let mut smallest = self
            .largest
            .checked_sub(self.first_range)
            .ok_or(Structural::AckRangeUnderflow)?;
        for (gap, range) in &self.ranges {
            let largest = smallest
                .checked_sub(*gap)
                .and_then(|v| v.checked_sub(2))
                .ok_or(Structural::AckRangeUnderflow)?;
            smallest = largest
                .checked_sub(*range)
                .ok_or(Structural::AckRangeUnderflow)?;
        }
        Ok(())
    }

    /// The encoded length in bytes, type code included — the
    /// packet-capacity truncation measures with this after every candidate
    /// pair, because a `(gap, range)` pair's own width depends on its
    /// values.
    pub(crate) fn encoded_len(&self) -> usize {
        varint_len(constants::FRAME_ACK) + self.body_len()
    }

    fn body_len(&self) -> usize {
        varint_len(self.largest)
            + varint_len(self.ack_delay)
            + varint_len(self.ranges.len() as u64)
            + varint_len(self.first_range)
            + self
                .ranges
                .iter()
                .map(|(gap, range)| varint_len(*gap) + varint_len(*range))
                .sum::<usize>()
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        put_varint(self.largest, out);
        put_varint(self.ack_delay, out);
        put_varint(self.ranges.len() as u64, out);
        put_varint(self.first_range, out);
        for (gap, range) in &self.ranges {
            put_varint(*gap, out);
            put_varint(*range, out);
        }
    }

    /// Parse an ACK body, returning it and the bytes consumed.
    fn parse_body(buf: &[u8]) -> Result<(Ack, usize), Structural> {
        let mut cursor = Cursor::new(buf);
        let largest = cursor.varint()?;
        let ack_delay = cursor.varint()?;
        let range_count = cursor.varint()?;

        // Checked before the pairs are read, so a bogus count cannot make
        // the parser allocate against a `u64` it will then fail on.
        if range_count > constants::MAX_ACK_RANGES as u64 {
            return Err(Structural::AckRangeCount(range_count));
        }
        let first_range = cursor.varint()?;

        let mut ranges = Vec::with_capacity(range_count as usize);
        for _ in 0..range_count {
            let gap = cursor.varint()?;
            let range = cursor.varint()?;
            ranges.push((gap, range));
        }

        let ack = Ack {
            largest,
            ack_delay,
            first_range,
            ranges,
        };
        ack.validate()?;
        Ok((ack, cursor.consumed()))
    }
}

/// A CLOSE frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Close {
    /// A protocol error code, or an application code ≥ `0x10`.
    pub(crate) code: u64,
    /// At most [`CLOSE_REASON_MAX`](crate::constants::CLOSE_REASON_MAX)
    /// bytes. SHOULD be UTF-8, carried as bytes.
    pub(crate) reason: Vec<u8>,
}

impl Close {
    /// A CLOSE, with `reason` truncated to `CLOSE_REASON_MAX` and `code`
    /// capped at the varint maximum.
    ///
    /// An implementation must not be able to **produce** the over-length
    /// case it must kill on receipt. The handle truncates; truncating here
    /// as well means no path through the core can build one, including the
    /// handle-free core tests.
    ///
    /// The `code` cap lives here rather than in the encoder because it is
    /// the same rule as `reason`'s and belongs beside it. `close()` takes a
    /// bare `u64`, so a caller can hand it a value no varint encodes.
    /// Capping rather than refusing keeps `close()` infallible, which
    /// teardown requires.
    pub(crate) fn new(code: u64, reason: &[u8]) -> Self {
        let n = reason.len().min(constants::CLOSE_REASON_MAX);
        Self {
            code: code.min(VarInt::MAX_VALUE),
            reason: reason[..n].to_vec(),
        }
    }

    fn body_len(&self) -> usize {
        varint_len(self.code) + varint_len(self.reason.len() as u64) + self.reason.len()
    }

    fn encode_body(&self, out: &mut Vec<u8>) {
        debug_assert!(
            self.reason.len() <= constants::CLOSE_REASON_MAX,
            "§8.4: a CLOSE this implementation produced must never exceed CLOSE_REASON_MAX"
        );
        put_varint(self.code, out);
        put_varint(self.reason.len() as u64, out);
        out.extend_from_slice(&self.reason);
    }

    fn parse_body(buf: &[u8]) -> Result<(Close, usize), Structural> {
        let mut cursor = Cursor::new(buf);
        let code = cursor.varint()?;
        let reason_len = cursor.varint()?;
        if reason_len > constants::CLOSE_REASON_MAX as u64 {
            return Err(Structural::CloseReasonTooLong(reason_len));
        }
        let reason = cursor.bytes(reason_len as usize)?.to_vec();
        Ok((Close { code, reason }, cursor.consumed()))
    }
}

/// The structural failure class — a **signalled death**
/// (`docs/spec/08-frames.md` FR-2).
///
/// Every variant is answered identically on the wire: one trace on
/// `slither::frames`, CLOSE with `PROTOCOL_VIOLATION`, the closing state,
/// and `ConnectionLost::ProtocolViolation { code }`. The variants exist for
/// the trace, which operators rely on — not for a
/// per-case behaviour, of which there is exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Structural {
    /// A type code outside the frame table, or one reserved (`0x05`) or not
    /// implemented by this build.
    #[error("unknown frame type {0:#x}")]
    UnknownType(u64),
    /// A varint ran past the end of the plaintext.
    #[error("a varint overruns the plaintext")]
    VarintOverrun,
    /// A length-delimited field ran past the end of the plaintext.
    #[error("a length field overruns the plaintext")]
    LengthOverrun,
    /// ACK's `range_count` exceeded `MAX_ACK_RANGES`.
    #[error("ACK range_count {0} exceeds MAX_ACK_RANGES")]
    AckRangeCount(u64),
    /// An ACK range descended below counter zero.
    #[error("an ACK range descends below counter zero")]
    AckRangeUnderflow,
    /// CLOSE's `reason_len` exceeded `CLOSE_REASON_MAX`.
    #[error("CLOSE reason_len {0} exceeds CLOSE_REASON_MAX")]
    CloseReasonTooLong(u64),
    /// A STREAM frame's `offset + length` exceeded 2⁶² − 1.
    #[error("a STREAM frame's offset + length exceeds 2⁶² − 1")]
    StreamOffsetOverflow,
    /// MAX_STREAMS' `max` exceeded 2⁶⁰ — unrepresentable as a stream index.
    /// The boundary is `>`, not `≥`.
    #[error("MAX_STREAMS max {0} exceeds 2⁶⁰")]
    MaxStreamsTooLarge(u64),
    /// *A `0x30` frame that is not the packet's final frame* — a frame
    /// followed something that extends to the end of the plaintext.
    ///
    /// **Unreachable against this parser, and minted anyway.** An
    /// extends-to-end body consumes the remainder *by definition*, so a
    /// following frame is absorbed into its data and is unobservable: the
    /// error stated on the receiver is really a **sender** prohibition
    /// wearing a receiver's clothes. It exists so the rule is nameable in
    /// the trace, and so the day a body parser gains a bound the
    /// guard is already the thing that fires.
    #[error("a frame follows one that extends to the end of the plaintext")]
    TrailingFrame,
}

/// The parse phase: the **whole** plaintext, applying nothing.
///
/// The caller applies the returned frames only if this returns `Ok`:
/// nothing from the packet is applied (no ACK scheduling, no state change
/// beyond the already-performed replay mark) when parsing fails
/// (`docs/spec/08-frames.md` FR-2).
///
/// An empty plaintext never reaches here: it is a keepalive and bypasses
/// the frame layer entirely (`docs/spec/07-session.md` SE-5). Passing one
/// in yields an empty frame list rather than an error, because "no frames"
/// is not a structural failure — the short-circuit belongs at the receive
/// path and is not duplicated here as a second opinion.
pub(crate) fn parse(plaintext: &[u8]) -> Result<Vec<Frame>, Structural> {
    let mut frames = Vec::new();
    let mut cursor = Cursor::new(plaintext);

    while !cursor.is_empty() {
        // At most one extends-to-end frame, in final position. Reaching here with one already parsed means a frame followed it.
        //
        // **This is dead by construction and deliberately written.** Both
        // extends-to-end bodies (¬LEN STREAM and `0x30` DATAGRAM) consume
        // `cursor.rest()`, so the loop condition above is already false —
        // see [`Structural::TrailingFrame`] for why the rule is minted
        // rather than dropped. It is not a second opinion on a check that
        // exists elsewhere: nothing else states it on the receive side.
        if frames.last().is_some_and(Frame::extends_to_end) {
            return Err(Structural::TrailingFrame);
        }
        // The type code is itself a varint (`docs/spec/08-frames.md` FR-1).
        let ty = cursor.varint()?;
        let frame = match ty {
            constants::FRAME_PADDING => Frame::Padding,
            constants::FRAME_PING => Frame::Ping,
            constants::FRAME_ACK => {
                let (ack, used) = Ack::parse_body(cursor.rest())?;
                cursor.advance(used);
                Frame::Ack(ack)
            }
            constants::FRAME_RESET_STREAM => {
                let (reset, used) = ResetStream::parse_body(cursor.rest())?;
                cursor.advance(used);
                Frame::ResetStream(reset)
            }
            ty @ constants::FRAME_STREAM_BASE..=constants::FRAME_STREAM_MAX => {
                let (stream, used) = Stream::parse_body(ty, cursor.rest())?;
                cursor.advance(used);
                Frame::Stream(stream)
            }
            constants::FRAME_MAX_DATA => Frame::MaxData(cursor.varint()?),
            constants::FRAME_MAX_STREAM_DATA => {
                let (grant, used) = MaxStreamData::parse_body(cursor.rest())?;
                cursor.advance(used);
                Frame::MaxStreamData(grant)
            }
            constants::FRAME_MAX_STREAMS_BIDI | constants::FRAME_MAX_STREAMS_UNI => {
                let max = cursor.varint()?;
                // The one structural error for MAX_STREAMS. The boundary is
                // `>`, not `≥`: opening stream index `i` requires a
                // cumulative limit > `i`, which makes 2⁶⁰ exactly the limit
                // that admits the largest representable index.
                if max > super::stream_id::MAX_STREAMS_CEILING {
                    return Err(Structural::MaxStreamsTooLarge(max));
                }
                if ty == constants::FRAME_MAX_STREAMS_BIDI {
                    Frame::MaxStreamsBidi(max)
                } else {
                    Frame::MaxStreamsUni(max)
                }
            }
            // Fewer than 8 bytes remaining after the type byte is the **only**
            // structural error either frame has, and it is the existing
            // [`Structural::LengthOverrun`] — every structural failure is
            // answered identically and the variants exist for the trace, so
            // a new one would add nothing. Exactly eight bytes are taken:
            // a ninth belongs to the next frame, not to this one.
            ty @ (constants::FRAME_PATH_CHALLENGE | constants::FRAME_PATH_RESPONSE) => {
                let mut value = [0u8; PATH_CHALLENGE_LEN];
                value.copy_from_slice(cursor.bytes(PATH_CHALLENGE_LEN)?);
                if ty == constants::FRAME_PATH_CHALLENGE {
                    Frame::PathChallenge(value)
                } else {
                    Frame::PathResponse(value)
                }
            }
            constants::FRAME_CLOSE => {
                let (close, used) = Close::parse_body(cursor.rest())?;
                cursor.advance(used);
                Frame::Close(close)
            }
            constants::FRAME_DATAGRAM | constants::FRAME_DATAGRAM_LEN => {
                let (datagram, used) = Datagram::parse_body(ty, cursor.rest())?;
                cursor.advance(used);
                Frame::Datagram(datagram)
            }
            // Everything else — the reserved `0x05` and any code outside the
            // table — is an unknown type.
            other => return Err(Structural::UnknownType(other)),
        };
        frames.push(frame);
    }

    Ok(frames)
}

/// Whether a packet carrying these frames is ack-eliciting.
///
/// A packet is ack-eliciting iff it contains at least one ack-eliciting
/// frame (`docs/spec/08-frames.md` FR-7).
pub(crate) fn packet_is_ack_eliciting(frames: &[Frame]) -> bool {
    frames.iter().any(Frame::is_ack_eliciting)
}

/// The ack-eliciting column of the frame table (`docs/spec/08-frames.md`
/// FR-3), as a pure function of the type code.
///
/// Table-driven over **all fourteen rows**, including any type the parser
/// cannot construct; see the module docs.
///
/// A code outside the table is not ack-eliciting because it is not a frame:
/// receiving one is a structural failure and the packet is never
/// applied. The answer here is unreachable for such a code and is `false`
/// rather than a panic, because a panic reachable from a received packet is
/// the wrong failure for a transport.
pub(crate) fn is_ack_eliciting(ty: u64) -> bool {
    match ty {
        constants::FRAME_PADDING => false,
        constants::FRAME_PING => true,
        constants::FRAME_ACK => false,
        constants::FRAME_RESET_STREAM => true,
        constants::FRAME_STREAM_BASE..=constants::FRAME_STREAM_MAX => true,
        constants::FRAME_MAX_DATA
        | constants::FRAME_MAX_STREAM_DATA
        | constants::FRAME_MAX_STREAMS_BIDI
        | constants::FRAME_MAX_STREAMS_UNI => true,
        // Load-bearing twice over: it is what puts the challenge in the
        // sent map so the path-validation death clock arms on it, and it is what makes the response elicit the peer's own ACK.
        constants::FRAME_PATH_CHALLENGE | constants::FRAME_PATH_RESPONSE => true,
        constants::FRAME_CLOSE => false,
        constants::FRAME_DATAGRAM | constants::FRAME_DATAGRAM_LEN => true,
        _ => false,
    }
}

/// The three retransmission classes (`docs/spec/08-frames.md` FR-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retransmission {
    /// STREAM: un-ACKed sub-ranges return to the pending set and are
    /// re-framed on fresh packet numbers.
    Ranges,
    /// The frame's *identity* re-queues and carries the freshest value.
    Regenerate,
    /// Loss is absorbed by the next ACK, probe, the unreliability
    /// contract, or the linger reply rule.
    Never,
}

/// The retransmission column of the frame table, as a pure function of the
/// type code.
///
/// `None` for a code outside the table, and for the reserved `0x05`, which
/// has no row to answer for.
pub(crate) fn retransmission(ty: u64) -> Option<Retransmission> {
    match ty {
        constants::FRAME_PADDING | constants::FRAME_PING | constants::FRAME_ACK => {
            Some(Retransmission::Never)
        }
        constants::FRAME_RESET_STREAM => Some(Retransmission::Regenerate),
        constants::FRAME_STREAM_BASE..=constants::FRAME_STREAM_MAX => Some(Retransmission::Ranges),
        constants::FRAME_MAX_DATA
        | constants::FRAME_MAX_STREAM_DATA
        | constants::FRAME_MAX_STREAMS_BIDI
        | constants::FRAME_MAX_STREAMS_UNI => Some(Retransmission::Regenerate),
        // `never` — **plus a standing obligation**. Neither frame is ever
        // re-queued by loss detection: the challenge is re-offered by the
        // pump for as long as the arming stands, and a lost response is asked
        // for again by the peer's still-standing challenge. "Never
        // retransmitted" here does not mean "sent once and lost forever",
        // which the path-validation no-deadlock argument could not survive.
        constants::FRAME_PATH_CHALLENGE | constants::FRAME_PATH_RESPONSE => {
            Some(Retransmission::Never)
        }
        // CLOSE is never *loss*-retransmitted; the linger's reply
        // (`docs/spec/13-close.md` CL-1) is a separate mechanism that does
        // not run through loss recovery.
        constants::FRAME_CLOSE => Some(Retransmission::Never),
        constants::FRAME_DATAGRAM | constants::FRAME_DATAGRAM_LEN => Some(Retransmission::Never),
        _ => None,
    }
}

/// The packing order (`docs/spec/08-frames.md` FR-6), expressed as stages
/// that can only run forwards.
///
/// Within a packet the sender packs the ACK first (if owed), then control
/// frames — `PATH_RESPONSE` and `PATH_CHALLENGE` **first among the control
/// frames**, then credit grants, RESET_STREAM, CLOSE — then STREAM and
/// DATAGRAM fill, then PING last if a probe still owes ack-eliciting
/// content.
///
/// **Byte placement and output priority answer different questions.** The
/// order decides byte placement inside a packet whose size is already
/// settled; the path-validation rules decide which class of output gets a
/// scarce budget at all. That is why the path frames sit inside the control
/// stage here while ranking above the pure ACK there: a packet carrying both
/// carries both. The fill stage sits between [`control`](Packing::control)
/// and [`ping`](Packing::ping).
pub(crate) struct Packing {
    frames: Vec<Frame>,
    used: usize,
    budget: usize,
    stage: Stage,
    /// At most one extends-to-end frame per packet, in final position.
    ///
    /// The rule is a property of the **stage**, not of STREAM: DATAGRAM is a
    /// second contributor to the same stage, and a check living in the stream fill loop would be duplicated
    /// there, and the duplicate would be the one that drifts.
    extends_to_end: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Ack,
    Control,
    Fill,
    Ping,
}

impl Packing {
    /// A packet plan with `MAX_PLAINTEXT` of room.
    pub(crate) fn new() -> Self {
        Self::bounded(constants::MAX_PLAINTEXT)
    }

    /// A packet plan bounded by something **smaller** than `MAX_PLAINTEXT`.
    ///
    /// The remaining anti-amplification room is the one such bound today
    /// (`docs/spec/07-session.md` SE-7). The pump sizes what it *builds* to what the budget
    /// will admit instead of building at full size and discovering the
    /// refusal, because a refusal is a **hold**: the packet that would have
    /// escaped the budget in one round trip is the one the full-size build
    /// never emits.
    ///
    /// `budget` is a **plaintext** length, not the datagram's, and is clamped
    /// to `MAX_PLAINTEXT`, so this can only ever shrink a packet and never
    /// widen that bound.
    pub(crate) fn bounded(budget: usize) -> Self {
        Self {
            frames: Vec::new(),
            used: 0,
            budget: budget.min(constants::MAX_PLAINTEXT),
            stage: Stage::Ack,
            extends_to_end: false,
        }
    }

    /// Stage 1 — the ACK, if one is owed.
    pub(crate) fn ack(&mut self, ack: Ack) -> bool {
        self.push(Stage::Ack, Frame::Ack(ack))
    }

    /// Stage 2 — control frames: credit grants, RESET_STREAM, CLOSE.
    pub(crate) fn control(&mut self, frame: Frame) -> bool {
        self.push(Stage::Control, frame)
    }

    /// Stage 2, **first among the control frames** — the path challenge.
    ///
    /// Packing the path frames ahead of every other control frame is what
    /// keeps the frame that **ends** the scarcity inside the packet the
    /// scarcity allowed, rather than trimmed out of it by a credit grant. It
    /// is emphatically **not**
    /// [`Stage::Ping`]: that stage is last, and under a room clamped near
    /// 39 bytes, last is nowhere.
    ///
    /// `false` when fewer than nine bytes remain, like every other planner
    /// verb — the frame is not truncated and the caller keeps owing it.
    pub(crate) fn path_challenge(&mut self, value: [u8; PATH_CHALLENGE_LEN]) -> bool {
        self.push(Stage::Control, Frame::PathChallenge(value))
    }

    /// Stage 2, beside [`path_challenge`](Self::path_challenge) — the echo.
    pub(crate) fn path_response(&mut self, value: [u8; PATH_CHALLENGE_LEN]) -> bool {
        self.push(Stage::Control, Frame::PathResponse(value))
    }

    /// Stage 3 — the STREAM and DATAGRAM fill.
    pub(crate) fn fill(&mut self, frame: Frame) -> bool {
        self.push(Stage::Fill, frame)
    }

    /// Stage 3 — one DATAGRAM, in whichever of its two forms fits.
    ///
    /// `false` leaves `data` unpacked and this packet untouched; the caller
    /// keeps it queued for the next one.
    ///
    /// **The form is chosen, not fixed:**
    ///
    /// 1. `0x31` when the length varint also fits — it leaves the packet
    ///    open, so the STREAM fill can still use the remaining room;
    /// 2. otherwise `0x30`, which extends to the end and therefore closes
    ///    the packet. This branch is what makes the maximum reachable at
    ///    all: 1169 bytes need `1 + 2 + 1169 = 1172 > MAX_PLAINTEXT` in the
    ///    `0x31` form (`docs/spec/11-datagrams.md` DG-2), so a build without it
    ///    silently never sends a maximum-size datagram;
    /// 3. otherwise nothing fits and the datagram waits.
    ///
    /// Trying `0x31` **first** is what bounds the cost to the streams: the
    /// extends-to-end form is used only when the length-prefixed one cannot
    /// be, never as a default.
    pub(crate) fn datagram(&mut self, data: &[u8]) -> bool {
        let n = data.len();
        // The type byte comes off the top for both forms; what is left is
        // what the body has to fit in.
        let Some(body) = self.room().checked_sub(1) else {
            return false;
        };
        let len_present = if varint_len(n as u64) + n <= body {
            true
        } else if n <= body {
            false
        } else {
            return false;
        };
        self.push(
            Stage::Fill,
            Frame::Datagram(Datagram {
                data: data.to_vec(),
                len_present,
            }),
        )
    }

    /// Stage 4 — PING last, if a probe still owes ack-eliciting content.
    pub(crate) fn ping(&mut self) -> bool {
        self.push(Stage::Ping, Frame::Ping)
    }

    /// Bytes still available under the budget.
    pub(crate) fn room(&self) -> usize {
        self.budget.saturating_sub(self.used)
    }

    /// The largest STREAM payload that still fits, given the frame's fixed
    /// fields. `None` when not even an empty frame fits.
    ///
    /// **The two answers are opposites and a caller must not collapse
    /// them** — `None` is *"no frame of any size fits"*, `Some(0)` is *"a
    /// frame fits, with no payload"*, which is reachable only at
    /// `room() == fixed + 1` and is exactly the width of an empty
    /// FIN-bearing frame. Reading both through `unwrap_or(0)` and guarding
    /// only the second would build a bare FIN against a full packet and
    /// hand it to [`fill`](Packing::fill), which could only refuse it.
    ///
    /// Written here because the length varint's own width depends on the
    /// payload length it describes — the one place in the codec where a
    /// field's size is a function of the value it precedes.
    ///
    /// # Scope: this query does **not** consult `extends_to_end`
    ///
    /// [`push`](Packing::push) refuses *everything* once that flag is set,
    /// whatever [`room`](Packing::room) says, and this answer is derived
    /// from `room()` alone. The gap is unreachable today only by an
    /// arithmetic accident: the sole frame that sets the flag is a ¬LEN
    /// (`0x30`) DATAGRAM, chosen only when `varint_len(n) + n > body`, so
    /// it always leaves `body - n < varint_len(n) <= 2` bytes — below the
    /// `fixed >= 2` of any STREAM frame, which makes this return `None`
    /// anyway. Add a third extends-to-end contributor, or
    /// start emitting the ¬LEN STREAM form
    /// [`Stream::new`](Stream::new) declines, and that accident stops
    /// holding: the flag must then move into this query rather than being
    /// checked one layer down.
    pub(crate) fn stream_payload_room(&self, id: StreamId, offset: u64) -> Option<usize> {
        let fixed = 1 + varint_len(id.as_u64()) + if offset != 0 { varint_len(offset) } else { 0 };
        let avail = self.room().checked_sub(fixed)?;
        // The smallest `len` varint that admits its own payload wins, and
        // trying them in increasing width yields the largest payload.
        for width in [1usize, 2, 4, 8] {
            if avail
                .checked_sub(width)
                .is_some_and(|p| varint_len(p as u64) <= width)
            {
                return Some(avail - width);
            }
        }
        None
    }

    /// The frames planned so far, in packing order.
    pub(crate) fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// The planned plaintext.
    pub(crate) fn into_plaintext(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.used);
        for frame in &self.frames {
            frame.encode(&mut out);
        }
        debug_assert_eq!(out.len(), self.used, "encoded_len disagrees with encode");
        debug_assert!(
            out.len() <= constants::MAX_PLAINTEXT,
            "§8.6's per-seal bound"
        );
        out
    }

    fn push(&mut self, stage: Stage, frame: Frame) -> bool {
        debug_assert!(
            stage >= self.stage,
            "§8.5's packing order runs forwards only: {stage:?} after {:?}",
            self.stage
        );
        self.stage = stage;

        // An extends-to-end frame is final, so nothing may follow it,
        // and there is at most one.
        if self.extends_to_end {
            return false;
        }

        let len = frame.encoded_len();
        if self.used + len > self.budget {
            return false;
        }
        self.extends_to_end = frame.extends_to_end();
        self.used += len;
        self.frames.push(frame);
        true
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Cursor — the one place a length check is written
// ═══════════════════════════════════════════════════════════════════════

/// A parse cursor over the plaintext.
///
/// Every overrun check in the structural class lives here, so no frame
/// parser above rewrites one and gets it wrong once.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    fn consumed(&self) -> usize {
        self.pos
    }

    fn advance(&mut self, n: usize) {
        self.pos += n;
    }

    fn varint(&mut self) -> Result<u64, Structural> {
        let (v, n) = varint::decode(self.rest()).ok_or(Structural::VarintOverrun)?;
        self.pos += n;
        Ok(v.into_inner())
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Structural> {
        let rest = self.rest();
        if rest.len() < n {
            return Err(Structural::LengthOverrun);
        }
        self.pos += n;
        Ok(&rest[..n])
    }
}

/// The encoded length of a value that must fit a varint.
///
/// Values above 2⁶² − 1 are saturated rather than refused: every field
/// slither *produces* is either a counter, a length bounded by
/// `MAX_PLAINTEXT`, or an application-chosen CLOSE code, and
/// `close(code, reason)` takes a bare `u64` with no documented cap.
fn to_varint(v: u64) -> VarInt {
    VarInt::new(v).unwrap_or(VarInt::MAX)
}

fn varint_len(v: u64) -> usize {
    to_varint(v).encoded_len()
}

fn put_varint(v: u64, out: &mut Vec<u8>) {
    varint::encode(to_varint(v), out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: &Frame) -> Vec<Frame> {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes);
        assert_eq!(bytes.len(), frame.encoded_len(), "encoded_len is wrong");
        parse(&bytes).expect("a frame this codec produced must parse")
    }

    #[test]
    fn padding_and_ping_are_one_byte_each() {
        assert_eq!(round_trip(&Frame::Padding), vec![Frame::Padding]);
        assert_eq!(round_trip(&Frame::Ping), vec![Frame::Ping]);

        let mut bytes = Vec::new();
        Frame::Padding.encode(&mut bytes);
        assert_eq!(bytes, vec![0x00]);
        bytes.clear();
        Frame::Ping.encode(&mut bytes);
        assert_eq!(bytes, vec![0x01]);
    }

    /// The two fixed-width path frames: nine bytes each, the
    /// eight opaque bytes carried verbatim and in order.
    #[test]
    fn the_path_frames_round_trip_as_nine_fixed_bytes() {
        let value = [1u8, 2, 3, 4, 5, 6, 7, 8];
        for frame in [Frame::PathChallenge(value), Frame::PathResponse(value)] {
            assert_eq!(frame.encoded_len(), 9, "1 type byte + 8 opaque bytes");
            assert_eq!(round_trip(&frame), vec![frame.clone()]);

            let mut bytes = Vec::new();
            frame.encode(&mut bytes);
            assert_eq!(bytes[0], frame.type_code() as u8);
            assert_eq!(&bytes[1..], &value, "the body is the eight bytes, raw");
        }
    }

    /// Any number may appear anywhere — before, between and after.
    #[test]
    fn padding_may_appear_anywhere() {
        let plaintext = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
        assert_eq!(
            parse(&plaintext).expect("PADDING is legal anywhere"),
            vec![
                Frame::Padding,
                Frame::Padding,
                Frame::Ping,
                Frame::Padding,
                Frame::Ping,
                Frame::Padding
            ]
        );
    }

    #[test]
    fn close_round_trips_with_code_and_reason() {
        let frame = Frame::Close(Close::new(0x42, b"because"));
        assert_eq!(
            round_trip(&frame),
            vec![Frame::Close(Close {
                code: 0x42,
                reason: b"because".to_vec()
            })]
        );
    }

    /// An empty reason is the graceful close's shape, and it must encode
    /// as `reason_len = 0` with no bytes rather than being skipped.
    #[test]
    fn close_with_an_empty_reason_round_trips() {
        let mut bytes = Vec::new();
        Frame::Close(Close::new(constants::NO_ERROR, b"")).encode(&mut bytes);
        assert_eq!(bytes, vec![0x1c, 0x00, 0x00]);
        assert_eq!(
            parse(&bytes).unwrap(),
            vec![Frame::Close(Close {
                code: 0,
                reason: Vec::new()
            })]
        );
    }

    /// `close()` truncates at the handle — and the core must not be
    /// able to produce the over-length case it kills on receipt.
    #[test]
    fn close_new_truncates_at_close_reason_max() {
        let long = vec![b'x'; constants::CLOSE_REASON_MAX + 64];
        let close = Close::new(1, &long);
        assert_eq!(close.reason.len(), constants::CLOSE_REASON_MAX);
    }

    /// Both sides of the boundary: exactly `CLOSE_REASON_MAX` parses,
    /// one more is a structural failure. Testing only the failing side
    /// would pass an implementation whose window is 16 bytes.
    #[test]
    fn close_reason_len_boundary_is_two_sided() {
        for (len, ok) in [
            (constants::CLOSE_REASON_MAX - 1, true),
            (constants::CLOSE_REASON_MAX, true),
            (constants::CLOSE_REASON_MAX + 1, false),
        ] {
            let mut bytes = vec![0x1c];
            put_varint(7, &mut bytes);
            put_varint(len as u64, &mut bytes);
            bytes.extend(std::iter::repeat_n(b'z', len));

            let parsed = parse(&bytes);
            assert_eq!(
                parsed.is_ok(),
                ok,
                "reason_len {len} should {} parse",
                if ok { "" } else { "not" }
            );
            if !ok {
                assert_eq!(
                    parsed.unwrap_err(),
                    Structural::CloseReasonTooLong(len as u64)
                );
            }
        }
    }

    #[test]
    fn close_reason_running_past_the_plaintext_is_structural() {
        let mut bytes = vec![0x1c];
        put_varint(1, &mut bytes);
        put_varint(8, &mut bytes);
        bytes.extend_from_slice(b"only4");
        assert_eq!(parse(&bytes).unwrap_err(), Structural::LengthOverrun);
    }

    #[test]
    fn ack_round_trips_with_extra_ranges() {
        let ack = Ack {
            largest: 100,
            ack_delay: 1234,
            first_range: 3,
            ranges: vec![(0, 1), (4, 2)],
        };
        assert_eq!(round_trip(&Frame::Ack(ack.clone())), vec![Frame::Ack(ack)]);
    }

    /// The newest-first descending order, read back off the wire.
    #[test]
    fn ack_ranges_are_descending_and_newest_first() {
        let ack = Ack {
            largest: 100,
            ack_delay: 0,
            first_range: 3,
            ranges: vec![(0, 1), (4, 2)],
        };
        // 97..=100, then gap 0 → largest 95, range 1 → 94..=95, then
        // gap 4 → largest 88, range 2 → 86..=88.
        assert_eq!(ack.ranges_desc(), vec![97..=100, 94..=95, 86..=88]);
    }

    /// Both sides of `MAX_ACK_RANGES`.
    #[test]
    fn ack_range_count_boundary_is_two_sided() {
        for (count, ok) in [
            (constants::MAX_ACK_RANGES - 1, true),
            (constants::MAX_ACK_RANGES, true),
            (constants::MAX_ACK_RANGES + 1, false),
        ] {
            let ack = Ack {
                largest: 1_000_000,
                ack_delay: 0,
                first_range: 0,
                ranges: vec![(0, 0); count],
            };
            let mut bytes = Vec::new();
            Frame::Ack(ack).encode(&mut bytes);

            let parsed = parse(&bytes);
            assert_eq!(parsed.is_ok(), ok, "range_count {count}");
            if !ok {
                assert_eq!(parsed.unwrap_err(), Structural::AckRangeCount(count as u64));
            }
        }
    }

    #[test]
    fn an_ack_range_below_counter_zero_is_structural() {
        // first_range alone descends past zero.
        let mut bytes = Vec::new();
        Frame::Ack(Ack {
            largest: 2,
            ack_delay: 0,
            first_range: 5,
            ranges: Vec::new(),
        })
        .encode(&mut bytes);
        assert_eq!(parse(&bytes).unwrap_err(), Structural::AckRangeUnderflow);

        // And a later pair descends past zero.
        let mut bytes = Vec::new();
        Frame::Ack(Ack {
            largest: 10,
            ack_delay: 0,
            first_range: 4,
            ranges: vec![(9, 0)],
        })
        .encode(&mut bytes);
        assert_eq!(parse(&bytes).unwrap_err(), Structural::AckRangeUnderflow);
    }

    #[test]
    fn a_truncated_ack_is_structural() {
        let bytes = vec![0x02, 0x05]; // type + largest, then nothing
        assert_eq!(parse(&bytes).unwrap_err(), Structural::VarintOverrun);
    }

    /// `0x05` is reserved: like any unknown type, receiving it is a
    /// structural failure.
    #[test]
    fn the_reserved_type_is_an_unknown_type() {
        assert_eq!(
            parse(&[constants::FRAME_STOP_SENDING_RESERVED as u8]).unwrap_err(),
            Structural::UnknownType(0x05)
        );
    }

    /// `0x3f` is one byte and unassigned; `0x7f` is the first byte of a
    /// **two**-byte varint (prefix `01`), so on its own it is a truncated
    /// varint rather than an unknown type — both are structural
    /// class, and the distinction is the trace's, not the wire's.
    #[test]
    fn an_unknown_type_is_structural() {
        assert_eq!(parse(&[0x3f]).unwrap_err(), Structural::UnknownType(0x3f));
        assert_eq!(parse(&[0x7f]).unwrap_err(), Structural::VarintOverrun);
        // A well-formed two-byte encoding of an unassigned code is an
        // unknown type, not a truncation.
        assert_eq!(
            parse(&[0x40, 0x7f]).unwrap_err(),
            Structural::UnknownType(0x7f)
        );
    }

    /// A **valid** frame followed by an unknown type is still a structural
    /// failure, and the valid frame is not returned — this is the
    /// assertion that separates parse-then-apply from a streaming
    /// parse-and-apply loop.
    #[test]
    fn a_valid_frame_before_an_unknown_type_is_not_applied() {
        let mut bytes = Vec::new();
        Frame::Close(Close::new(9, b"bye")).encode(&mut bytes);
        bytes.push(0x3f);
        assert_eq!(parse(&bytes).unwrap_err(), Structural::UnknownType(0x3f));
    }

    /// A non-minimal varint type code is legal (a receiver accepts
    /// any length), so a two-byte-encoded PING is a PING.
    #[test]
    fn a_non_minimally_encoded_type_code_still_parses() {
        assert_eq!(parse(&[0x40, 0x01]).unwrap(), vec![Frame::Ping]);
    }

    /// The ack-eliciting column, **every row** — including the types the
    /// parser cannot construct. A classifier covering only the parsed frames
    /// is correct by accident; this is what separates them.
    ///
    /// Both path frames are `true`, and both are load-bearing: the
    /// challenge's arms the path-validation death clock, the response's
    /// elicits the peer's ACK.
    #[test]
    fn ack_eliciting_matches_the_whole_of_table_8_3() {
        let expected: &[(u64, bool)] = &[
            (constants::FRAME_PADDING, false),
            (constants::FRAME_PING, true),
            (constants::FRAME_ACK, false),
            (constants::FRAME_RESET_STREAM, true),
            (0x08, true),
            (0x09, true),
            (0x0a, true),
            (0x0b, true),
            (0x0c, true),
            (0x0d, true),
            (0x0e, true),
            (0x0f, true),
            (constants::FRAME_MAX_DATA, true),
            (constants::FRAME_MAX_STREAM_DATA, true),
            (constants::FRAME_MAX_STREAMS_BIDI, true),
            (constants::FRAME_MAX_STREAMS_UNI, true),
            (constants::FRAME_PATH_CHALLENGE, true),
            (constants::FRAME_PATH_RESPONSE, true),
            (constants::FRAME_CLOSE, false),
            (constants::FRAME_DATAGRAM, true),
            (constants::FRAME_DATAGRAM_LEN, true),
        ];
        assert_eq!(
            expected.len(),
            21,
            "§8.3's fourteen rows, less the reserved `0x05`, with the STREAM \
             and DATAGRAM rows expanded to their eight and two codes"
        );
        for (ty, want) in expected {
            assert_eq!(is_ack_eliciting(*ty), *want, "type {ty:#x}");
        }
    }

    /// The three classes, every row of the frame table.
    #[test]
    fn retransmission_classes_match_the_whole_of_table_8_3() {
        use Retransmission::*;
        let expected: &[(u64, Option<Retransmission>)] = &[
            (constants::FRAME_PADDING, Some(Never)),
            (constants::FRAME_PING, Some(Never)),
            (constants::FRAME_ACK, Some(Never)),
            (constants::FRAME_RESET_STREAM, Some(Regenerate)),
            (constants::FRAME_STOP_SENDING_RESERVED, None),
            (0x08, Some(Ranges)),
            (0x0f, Some(Ranges)),
            (constants::FRAME_MAX_DATA, Some(Regenerate)),
            (constants::FRAME_MAX_STREAM_DATA, Some(Regenerate)),
            (constants::FRAME_MAX_STREAMS_BIDI, Some(Regenerate)),
            (constants::FRAME_MAX_STREAMS_UNI, Some(Regenerate)),
            (constants::FRAME_PATH_CHALLENGE, Some(Never)),
            (constants::FRAME_PATH_RESPONSE, Some(Never)),
            (constants::FRAME_CLOSE, Some(Never)),
            (constants::FRAME_DATAGRAM, Some(Never)),
            (constants::FRAME_DATAGRAM_LEN, Some(Never)),
            (0x77, None),
        ];
        for (ty, want) in expected {
            assert_eq!(retransmission(*ty), *want, "type {ty:#x}");
        }
    }

    /// A packet is ack-eliciting iff at least one of its frames is — so a
    /// CLOSE-and-PADDING packet is not, and adding a PING makes it so.
    #[test]
    fn packet_ack_eliciting_is_an_any_over_frames() {
        let quiet = vec![Frame::Close(Close::new(0, b"")), Frame::Padding];
        assert!(!packet_is_ack_eliciting(&quiet));

        let mut loud = quiet.clone();
        loud.push(Frame::Ping);
        assert!(packet_is_ack_eliciting(&loud));
    }

    /// The packing order, as the packer produces it: ACK, then CLOSE, then PING.
    #[test]
    fn packing_emits_ack_then_control_then_ping() {
        let mut packing = Packing::new();
        assert!(packing.ack(Ack {
            largest: 5,
            ack_delay: 0,
            first_range: 0,
            ranges: Vec::new()
        }));
        assert!(packing.control(Frame::Close(Close::new(0, b""))));
        assert!(packing.ping());

        let types: Vec<u64> = packing.frames().iter().map(Frame::type_code).collect();
        assert_eq!(
            types,
            vec![
                constants::FRAME_ACK,
                constants::FRAME_CLOSE,
                constants::FRAME_PING
            ]
        );

        let plaintext = packing.into_plaintext();
        let parsed = parse(&plaintext).unwrap();
        assert_eq!(
            parsed.iter().map(Frame::type_code).collect::<Vec<_>>(),
            types
        );
    }

    /// The budget: the packer refuses a frame that would not fit rather
    /// than truncating one.
    #[test]
    fn packing_refuses_a_frame_that_would_overrun_max_plaintext() {
        let mut packing = Packing::new();
        // Fill the budget with CLOSEs, then check the next one is refused
        // and the plaintext still fits.
        let mut accepted = 0;
        while packing.control(Frame::Close(Close::new(
            1,
            &[b'x'; constants::CLOSE_REASON_MAX],
        ))) {
            accepted += 1;
            assert!(accepted < 64, "the budget must bind");
        }
        assert!(accepted > 0);
        assert!(packing.into_plaintext().len() <= constants::MAX_PLAINTEXT);
    }
}
