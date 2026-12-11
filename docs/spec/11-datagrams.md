# 11 · Datagrams

This file defines unreliable datagrams carried in DATAGRAM frames. Depends
on [FR-3](08-frames.md#fr-3), [FR-4](08-frames.md#fr-4),
[FR-7](08-frames.md#fr-7), [RC-7](12-recovery.md#rc-7),
[FC-6](10-flow-control.md#fc-6), [CN-2](14-constants.md#cn-2). Normative
unless marked informative.

<a id="dg-1"></a>
## DG-1 · What a datagram promises

A datagram is an application payload carried in one DATAGRAM frame, type
0x30 (data to the end of the plaintext) or 0x31 (with a length field)
([FR-4](08-frames.md#fr-4)) [REQUIRED]:

1. Delivery, order and uniqueness are not promised, and a datagram has no
   identifier. An application that needs one embeds its own.
2. A DATAGRAM frame is ack-eliciting. An ACK of its packet says the packet
   arrived, not that the application received the datagram.
3. Datagrams are congestion-controlled: their packets count in flight and
   wait for the window ([RC-7](12-recovery.md#rc-7)).
4. A lost datagram is never sent again ([FR-7](08-frames.md#fr-7)).
5. Datagrams consume no flow-control credit ([FC-6](10-flow-control.md#fc-6)).

<a id="dg-2"></a>
## DG-2 · Size

A datagram never spans packets, so its size follows from MAX_PLAINTEXT
(1170 B) [WIRE]: the largest payload is MAX_DATAGRAM_PAYLOAD (1169 B),
one 0x30 frame whose type takes one byte. A receiver needs no size rule,
since a frame cannot extend past its packet's plaintext
([FR-2](08-frames.md#fr-2)). The payload may be empty (0x30 with no data,
or 0x31 with length 0); an empty datagram is delivered like any other.

Informative: the reference refuses a larger payload at its sending
interface, before anything reaches the wire.

<a id="dg-3"></a>
## DG-3 · Queues (informative)

The reference implementation keeps DATAGRAM_SEND_QUEUE (64) datagrams waiting to
be sent and DATAGRAM_RECV_QUEUE (64) received datagrams waiting for the
application, per connection. Both are bounded by count; when one is full the
oldest entry is dropped and the new one always enters. Each drop is counted and
logged; the receive-side log is rate-limited. Datagrams still queued for sending
when the connection closes are discarded.
