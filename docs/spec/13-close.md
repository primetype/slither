# 13 · Close

How a connection ends: the CLOSE frame, the closing and draining states,
the error codes. Depends on [SE-3](07-session.md#se-3) and
[FR-4](08-frames.md#fr-4). Normative unless marked informative.

Only a CLOSE frame inside an authenticated Data packet ends a connection
by signal; nothing unauthenticated can. Packet type 0x04 is reserved and
never sent ([PKT-1](01-packets.md#pkt-1)).

<a id="cl-1"></a>
## CL-1 · Closing

A side closes a connection on its application's request, or after a
violation by the peer ([FR-2](08-frames.md#fr-2)):

1. It sends one Data packet carrying the CLOSE frame and no other frame
   (no ACK, no PATH_CHALLENGE), and enters
   **closing** for `CLOSE_LINGER` (5 s) from that instant.
2. While closing it keeps its keys, its send counter and its replay window.
   It sends nothing but CLOSE replies (rule 3): no keepalive, no
   retransmission, no other frame. It runs no dead timeout and does not
   roam ([SE-6](07-session.md#se-6)). Of what it receives, it applies only
   a CLOSE frame (rule 5); every other frame is ignored.
3. Reply rule: each authenticated, fresh packet it receives
   ([SE-3](07-session.md#se-3)) is answered with the same CLOSE, sent to
   the peer address, at most once per `CLOSE_REPLY_MIN_INTERVAL` (1 s). The
   opening CLOSE does not count, so the first reply is sent at once. A
   packet that fails to open or fails the replay check gets no reply.
4. CLOSE is not ack-eliciting and is never retransmitted by loss recovery;
   the reply rule is its only repetition. The amplification limit
   ([SE-7](07-session.md#se-7)) applies to it; a CLOSE the limit holds is
   sent as a later reply, and a reply the limit holds still uses up its
   1 s interval.
5. A CLOSE received while closing moves the connection to draining
   ([CL-2](#cl-2)).
6. When the linger expires, all state is dropped.
7. Until then a closing (or draining) connection is still the connection
   to its peer's static for [AD-5](06-admission.md#ad-5): a message 1 from
   that static may replace it under AD-5's rule, and a refused one starts
   no contested probe.

A side that has no session yet (its handshake never completed) has nothing
to seal and sends nothing when it gives up.

<a id="cl-2"></a>
## CL-2 · Receiving CLOSE

1. A live connection that receives an authenticated, fresh CLOSE frame
   sends nothing in response and enters **draining** for `CLOSE_LINGER`
   (5 s): it discards every packet, sends nothing, then drops all state.
   The code and reason are reported to the application.
2. A CLOSE received while closing moves to draining with the closing
   deadline unchanged: the linger does not restart.
3. A CLOSE received while draining changes nothing.

Informative: two sides that close at the same time each receive the
other's CLOSE and fall silent, instead of replying to each other for 5 s.

<a id="cl-3"></a>
## CL-3 · Error codes

| Code | Name | Meaning | Carried in |
|---|---|---|---|
| 0x00 | `NO_ERROR` | graceful close, or a send half abandoned | CLOSE, RESET_STREAM |
| 0x01 | `PROTOCOL_VIOLATION` | structural failure, or no more specific code | CLOSE |
| 0x02 | `FLOW_CONTROL_ERROR` | advertised credit exceeded | CLOSE |
| 0x03 | `STREAM_LIMIT_ERROR` | cumulative stream limit exceeded | CLOSE |
| 0x04 | `STREAM_STATE_ERROR` | a stream its sender could not use | CLOSE |
| 0x05 | `FINAL_SIZE_ERROR` | a final size contradicted | CLOSE |
| 0x06 | `MESSAGE_OVERFLOW` | a message over `MESSAGE_RECV_MAX` | RESET_STREAM only |
| 0x07-0x0f | reserved | | MUST NOT be sent |
| >= 0x10 | application | `APPLICATION_ERROR_BASE` and up | CLOSE |

Where each code arises: [FR-2](08-frames.md#fr-2), [FR-4](08-frames.md#fr-4),
[FR-5](08-frames.md#fr-5), [FC-5](10-flow-control.md#fc-5),
[ST-4](09-streams.md#st-4). `MESSAGE_OVERFLOW` is never carried in CLOSE.
A receiver MUST accept any code, a reserved one included. An application
close SHOULD use `NO_ERROR` or a code of 0x10 or more; the reference
implementation passes an application's code through unchecked.

<a id="cl-4"></a>
## CL-4 · How connections end

| Cause | Transmitted | The peer observes | Rule |
|---|---|---|---|
| dead timeout | nothing | its own dead timeout | [SE-5](07-session.md#se-5) |
| contested probe unanswered | the probe, then nothing | its own dead timeout | [SE-5](07-session.md#se-5) |
| counter exhausted | nothing | its own dead timeout | [SE-2](07-session.md#se-2) |
| local close | CLOSE, then replies | CLOSE | [CL-1](#cl-1) |
| peer's CLOSE | nothing | (it closed) | [CL-2](#cl-2) |
| violation by the peer | CLOSE with the code, then replies | CLOSE | [FR-2](08-frames.md#fr-2) |
| replaced (same static) | nothing | (it reconnected) | [AD-5](06-admission.md#ad-5) |
| endpoint stopped | nothing | its own dead timeout | [SE-5](07-session.md#se-5) |

The contested row is DH family only; a peer that has restarted holds no
connection and observes nothing.
