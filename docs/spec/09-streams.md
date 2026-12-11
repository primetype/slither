# 09 · Streams

This file defines stream identifiers, how streams open, carry data, reset
and close, and messages. Depends on [HD-1](04-handshake-dh.md#hd-1),
[HK-4](05-handshake-kem.md#hk-4), [FR-1](08-frames.md#fr-1),
[FR-4](08-frames.md#fr-4), [FR-5](08-frames.md#fr-5),
[FR-7](08-frames.md#fr-7), [FC-1](10-flow-control.md#fc-1),
[FC-4](10-flow-control.md#fc-4), [CL-3](13-close.md#cl-3),
[CN-3](14-constants.md#cn-3). Normative unless marked informative.

A stream is an ordered, reliable byte sequence inside one connection,
carried in STREAM frames and ended by a FIN or by RESET_STREAM
([FR-4](08-frames.md#fr-4)). Streams do not block each other.

<a id="st-1"></a>
## ST-1 · Stream IDs

A stream ID is a varint ([FR-1](08-frames.md#fr-1)) [WIRE]:

| Bits | Meaning |
|---|---|
| bit 0 (0x01) | opener: 0 = the connection's initiator, 1 = its responder |
| bit 1 (0x02) | direction: 0 = bidirectional, 1 = unidirectional |
| bits 2 and up | index: `id >> 2`, at most 2^60 - 1 |

1. The two low bits give four ID spaces. Each opener allocates the
   indexes of its own two spaces in order from 0 and never reuses one.
2. The roles are the Noise roles of the handshake whose keys the
   connection uses, on both families and after a simultaneous open: the
   side that sent that handshake's message 1 uses opener bit 0. They never
   change.
3. A bidirectional stream has a send half and a receive half at each end.
   A unidirectional stream has a send half at its opener and a receive
   half at the peer.

<a id="st-2"></a>
## ST-2 · Implicit open and the closed-stream watermark

There is no open frame [REQUIRED].

1. A STREAM or RESET_STREAM frame naming index N of a peer's space opens
   N and every lower index of that space not yet opened, subject to the
   stream limit ([FC-4](10-flow-control.md#fc-4)).
2. A STREAM frame with no data and no FIN still opens the stream; it
   delivers nothing, pins no final size and consumes no credit.
3. Each space keeps a watermark: the highest index of a fully closed
   stream (ST-5). After the legality step of FR-5, a STREAM or
   RESET_STREAM frame naming an index at or below the watermark that is
   not open is ignored and its packet is
   acknowledged as usual. The stream is not opened again. This is what
   keeps a late retransmission from delivering a stream's data twice.

[FR-5](08-frames.md#fr-5) gives the order in which a receiver checks a
STREAM frame.

<a id="st-3"></a>
## ST-3 · Stream data

Each STREAM frame carries a byte range `[offset, offset + length)` of its
stream [REQUIRED].

1. Ranges arrive in any order and may overlap. The receiver delivers
   each byte to the application once, in offset order. A sender MUST
   send the same value for a byte every time it sends that byte.
2. A frame with the FIN flag pins the final size at `offset + length`;
   a RESET_STREAM pins it at its `final_size` (ST-4). Data beyond a
   pinned final size, a final size below data already received, or two
   pinned sizes that differ is FINAL_SIZE_ERROR.
3. Bytes sent again consume no new credit
   ([FC-6](10-flow-control.md#fc-6)). Reassembly state is bounded by
   credit, not by frame count ([FC-5](10-flow-control.md#fc-5)).

<a id="st-4"></a>
## ST-4 · Reset

1. A sender that abandons a send half sends RESET_STREAM with
   `final_size` equal to the end offset of the highest byte it actually
   transmitted on that stream, or 0 if none. Bytes accepted from the
   application but never sent do not count. It stops sending the
   stream's data and re-sends the RESET_STREAM until it is acknowledged
   [REQUIRED]. The application chooses the error code.
2. The receiver checks `final_size` under ST-3(2) and against the
   stream and connection limits (FLOW_CONTROL_ERROR,
   [FC-5](10-flow-control.md#fc-5)) before changing any state, then
   counts it against connection credit as if those bytes had arrived
   ([FC-1](10-flow-control.md#fc-1)). Later STREAM frames for the reset
   half are checked the same way and discarded. A RESET_STREAM for a
   receive half that already has every byte up to its final size and the
   FIN is ignored if the sizes agree, and is FINAL_SIZE_ERROR otherwise.
   A receive half still missing bytes takes the reset. On a
   bidirectional stream the reset ends only the half it names.
3. Receiver-emitted reset. A receiver that consumes unidirectional
   streams as messages (ST-6) MAY reset a peer stream not yet taken by
   its application whose highest received offset reaches
   MESSAGE_RECV_MAX (262 144 B) with no final size pinned. The reference
   does so only while its application is waiting for a message; a sender
   MUST NOT rely on either outcome. The reset is RESET_STREAM with error
   code MESSAGE_OVERFLOW (0x06); `final_size` carries the highest
   received offset and is informative. The receiver frees the receive
   half at once, releases connection credit up to the stream limit it
   advertised ([FC-3](10-flow-control.md#fc-3)), and re-sends the frame
   until acknowledged. This is the only case in which a receiver sends
   RESET_STREAM.
4. A sender receiving a RESET_STREAM, whatever its code, for a
   unidirectional stream it opened MUST stop sending the stream and free
   its send half. No credit accounting changes in that direction.

<a id="st-5"></a>
## ST-5 · Lifecycle (informative)

The halves follow RFC 9000 Section 3:

```
send: Ready -write-> Send -FIN sent-> DataSent -all acked-> DataRecvd
        |              |                |
        +---reset------+----------------+-> ResetSent -acked-> ResetRecvd

recv: Recv -FIN-> SizeKnown -all bytes-> DataRecvd -all read-> DataRead
        |             |
        +-RESET_STREAM+-> ResetRecvd -reset seen-> ResetRead
```

1. A send half is freed when all its bytes and the FIN are acknowledged,
   or when its RESET_STREAM is acknowledged.
2. A receive half is freed when the application has read to the final
   size, has seen the reset, or has abandoned the stream, or when the
   receiver resets it under ST-4(3).
3. A stream is fully closed when all its halves are freed. Full closure
   of a stream the peer opened earns the peer one stream of credit
   ([FC-4](10-flow-control.md#fc-4)) and may raise the watermark (ST-2).
   Freeing a receive half releases connection credit
   ([FC-3](10-flow-control.md#fc-3)).

<a id="st-6"></a>
## ST-6 · Messages

A message is a convention over unidirectional streams. A peer that sends
messages MUST follow it [REQUIRED]:

1. A message is one unidirectional stream carrying the whole payload and
   a FIN. Its length is at most MESSAGE_RECV_MAX (262 144 B), which
   equals the initial stream window, so the message never needs more
   stream credit.
2. The FIN MUST ride the STREAM frame that carries the message's last
   byte. A message of exactly MESSAGE_RECV_MAX bytes whose FIN travelled
   in a later frame would match ST-4(3) and be reset.
3. A receiver delivers a message only when every byte and the FIN have
   arrived, then frees the stream.
4. Nothing on the wire tells a message from a stream. The receiving
   application decides, per connection, whether it reads its peer's
   unidirectional streams as messages or as streams. Bidirectional
   streams are never messages.
