//! Connection-event publishing: what the driver does with each
//! `ConnEvent` a connection core emits, written against the cell alone so
//! that more than one driver can call it.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;

use crate::core::{ConnEvent, Dir};
use crate::error::ConnectionLost;
use crate::packet::SessionKeys;

use super::shared::{ConnCell, NotificationSlots, Wakers, wake_settled};

/// Turn a `ConnEvent` into the shell surface it serves.
///
/// `establish` runs for `ConnEvent::Established`, the one event whose
/// answer needs the driver rather than the cell.
pub(super) fn publish<S: SessionKeys>(
    cell: &Rc<RefCell<ConnCell<S>>>,
    event: ConnEvent,
    establish: impl FnOnce(),
) {
    match event {
        ConnEvent::Established => establish(),
        ConnEvent::Closed(lost) => latch(cell, lost),

        // The waker maps. Every arm takes the wakers **inside**
        // the borrow and wakes them **outside** it — see `wake_stream`.
        ConnEvent::StreamReadable { r } => {
            wake_stream(cell, |cell| cell.blocked_readers.get_mut(&r));
        }
        ConnEvent::StreamWritable { r } => {
            wake_stream(cell, |cell| cell.blocked_writers.get_mut(&r));
        }
        // The **reader** is woken: `poll_read` re-polls and surfaces
        // `Err(ReadError::Reset)`.
        //
        // `acked()`'s two maps are woken as well. It is a **wake and
        // not a verdict**: on a bidi stream this is the peer's reset of
        // our *receive* half, our send half is untouched, and
        // `poll_acked` must go on waiting.
        //
        // **The blocked writer is woken too.** The one reset of ours a
        // peer can cause is the receiver-emitted overflow reset of a
        // message stream, and the sender is **stalled at the stream
        // window** when it arrives: that writer is parked in
        // `blocked_writers`, and without this line it is woken by
        // nothing and stalls for ever.
        ConnEvent::StreamReset { r, error_code } => {
            // **Latch before waking.** The next ACK frees a peer-reset
            // half and emits `StreamFinished`; without the latch, the
            // writer this wake unparks would then be told `Finished`
            // and `acked()` would answer `Ok(())` — success reported
            // over data the peer discarded.
            //
            // But only on a **unidirectional** stream. `peer_resets` is
            // read by the *send* half alone (`SendStream::poll_write`,
            // `poll_finish`, `poll_acked`), and the premise — the bytes
            // were discarded — holds for the **receiver-emitted**
            // overflow reset, which exists only on the uni message
            // path.
            //
            // On a **bidirectional** stream the same frame means the
            // peer abandoned **its own** send direction, which says
            // nothing about our bytes: an uninterested receiver drops
            // its handle and discards arrivals, and the sender runs to
            // FIN or resets. Latching there would make the canonical
            // client shape — read a `BiStream` to EOF, drop it — fail
            // the peer's `shutdown()` with `Reset(0)` **after the
            // payload had arrived whole**.
            //
            // The recv half is untouched: it learns of the reset through
            // the core.
            let gates_our_send_half = cell
                .borrow()
                .core
                .as_ref()
                .and_then(|core| core.stream_id(r))
                .is_some_and(|id| id.dir() == Dir::Uni);
            if gates_our_send_half {
                cell.borrow_mut().peer_resets.insert(r, error_code);
            }
            wake_stream(cell, |cell| cell.blocked_readers.get_mut(&r));
            wake_stream(cell, |cell| cell.blocked_writers.get_mut(&r));
            wake_stream(cell, |cell| cell.blocked_ackers.get_mut(&r));
            wake_settled(cell);
        }
        // **All of them, not one.** The core emits one event per
        // newly-opened stream, and an implicit open of index 5 opens
        // six streams; but a wake is not a promise of a stream either
        // way, so every parked `accept_*` re-polls and claims at most
        // one. Waking a single waiter per event would be an assumption
        // about a correspondence the core does not guarantee.
        ConnEvent::StreamOpened { dir } => {
            wake_stream(cell, |cell| Some(&mut cell.stream_acceptors[dir.slot()]));
        }
        // **Both sets, for `Dir::Uni`.** The stream allowance is what
        // `open_uni()` waits on *and* what a `send_message()` refused
        // before its own `open` waits on — a message's stream is
        // allocated from the same cumulative limit and surfaces no
        // handle, so nothing else would ever wake it.
        ConnEvent::StreamsAvailable { dir } => {
            wake_stream(cell, |cell| Some(&mut cell.stream_openers[dir.slot()]));
            if dir == Dir::Uni {
                wake_stream(cell, |cell| Some(&mut cell.message_senders));
            }
        }
        // The connection credit, for the one verb
        // that can be refused for it while holding no stream.
        // `StreamWritable` covers every *half* with a blocked writer;
        // this covers the message that has not opened one yet.
        ConnEvent::SendCreditAvailable => {
            wake_stream(cell, |cell| Some(&mut cell.message_senders));
        }
        // The claim verbs for messages and datagrams. One event per
        // claimable item, and a wake is still not a promise: several
        // parked readers all re-poll and at most one claims.
        ConnEvent::MessageReadable => {
            wake_stream(cell, |cell| Some(&mut cell.message_readers));
        }
        ConnEvent::DatagramReadable => {
            wake_stream(cell, |cell| Some(&mut cell.datagram_readers));
        }
        // **`acked()`.** The event is `DataRecvd`: every byte of this
        // send half **and its FIN** acknowledged.
        // It is latched as well as woken — see
        // [`ConnCell::finished_senders`] for why a wake alone hangs the
        // ordinary sequence — and the connection-level snapshot is
        // re-polled beside it, since a stream reaching `DataRecvd` is
        // one of the two things that can settle one.
        ConnEvent::StreamFinished { r } => {
            let woken = {
                let mut borrow = cell.borrow_mut();
                let mut woken = borrow.note_send_finished(r);
                woken.extend(borrow.settled_wakers.take_all());
                woken
            };
            for waker in woken {
                waker.wake();
            }
        }

        // The three notifications. Each fills its slot
        // and wakes the one set; the slot is what makes the fact
        // **retained** rather than dropped on the floor between the
        // application's two visits, and the wake is what releases a
        // `notified()` that is parked right now.
        //
        // `AddressMoved` also moves the accessor: `remote_address()`
        // reads this field, and a roam is the only thing that ever
        // changes it after the install.
        ConnEvent::AddressMoved { from, to } => {
            notify(cell, |slots| slots.address_moved(from, to), Some(to));
        }
        ConnEvent::Contested => {
            notify(cell, NotificationSlots::contested, None);
        }
        ConnEvent::ContestCleared => {
            notify(cell, NotificationSlots::contest_cleared, None);
        }
    }
}

/// Fill one notification slot, optionally move the anchor mirror, and
/// wake the waiters **outside** the borrow.
///
/// [`wake_stream`]'s sibling: that one only selects a
/// set, and these three arms have to write before they wake.
pub(super) fn notify<S: SessionKeys>(
    cell: &Rc<RefCell<ConnCell<S>>>,
    fill: impl FnOnce(&mut NotificationSlots),
    anchor: Option<SocketAddr>,
) {
    let woken = {
        let mut borrow = cell.borrow_mut();
        if let Some(anchor) = anchor {
            borrow.remote_address = anchor;
        }
        fill(&mut borrow.notifications);
        borrow.notification_wakers.take_all()
    };
    for waker in woken {
        waker.wake();
    }
}

/// Wake one waker set, with the cell borrow released first.
///
/// The selector runs under the borrow and hands back the set; the wakes
/// happen after it ends. That order is the whole point: a `Waker` is
/// **application-supplied**, and an executor that polls a ready task
/// inline rather than queueing it re-enters `poll_read`/`poll_write`,
/// which take this same `borrow_mut`. `already mutably borrowed` inside
/// the driver task, from a consumer doing nothing wrong.
/// [`Wakers::take_all`] is `#[must_use]` so that this is the only
/// spelling the type permits, and this helper is where the six arms
/// share it rather than each restating it.
pub(super) fn wake_stream<S: SessionKeys>(
    cell: &Rc<RefCell<ConnCell<S>>>,
    select: impl FnOnce(&mut ConnCell<S>) -> Option<&mut Wakers>,
) {
    let woken = {
        let mut borrow = cell.borrow_mut();
        select(&mut borrow)
            .map(Wakers::take_all)
            .unwrap_or_default()
    };
    for waker in woken {
        waker.wake();
    }
}

/// The close latch: set once, read for ever.
///
/// The core emits `Closed` exactly once per connection and
/// `debug_assert!`s it, so the `is_none()` guard here is defence for the
/// one place a second value would be observable — [`stop`], which
/// latches `EndpointDropped` over connections that may already have
/// died.
///
/// # The wakers are woken with the borrow released
///
/// `Waker::wake` runs the **consumer's** executor, and an executor that
/// polls a ready task inline rather than queueing it re-enters
/// `Connection::poll_closed`, which takes this same `borrow_mut`. That
/// is `already mutably borrowed` inside the driver task — from a
/// consumer doing nothing wrong, on a `Waker` this crate does not
/// supply. So the borrow ends first and
/// [`Wakers::take_all`](super::shared::Wakers::take_all), which is
/// `#[must_use]`, is what makes that the only spelling available.
///
/// [`stop`]: super::driver::Driver::stop
pub(super) fn latch<S: SessionKeys>(cell: &Rc<RefCell<ConnCell<S>>>, lost: ConnectionLost) {
    let woken = {
        let mut borrow = cell.borrow_mut();
        if borrow.closed.is_some() {
            return;
        }
        borrow.closed = Some(lost);
        let mut woken = borrow.closed_wakers.take_all();
        // `notification_wakers` is taken here, beside `closed_wakers`
        // and for the same reason: a `notified()` parked with every slot
        // empty can only ever resolve from the latch, so nothing else
        // would release it. It is **not** in
        // `take_all_stream_wakers` — a notification survives the death
        // and the slots outlive it, so the sweep that frees the stream
        // verbs is the wrong place to say so.
        woken.extend(borrow.notification_wakers.take_all());
        // The stream waker maps sweep here too, and this is the only
        // thing that wakes a cell-parked stream waiter on **driver**
        // death: [`stop`] calls this, and `Drop for Driver` calls
        // `stop` on an unwind. Without it a writer parked on
        // flow-control credit parks for ever when the driver panics —
        // which no network fixture can produce, because a fixture that
        // loses, delays, duplicates and reorders cannot express "this
        // driver stopped".
        woken.extend(borrow.take_all_stream_wakers());
        woken
    };
    for waker in woken {
        waker.wake();
    }
}

/// hiss's channel binding for an installed session.
pub(super) fn session_id_of<S: SessionKeys>(
    cell: &Rc<RefCell<ConnCell<S>>>,
) -> Option<hiss::noise::SessionId> {
    let borrow = cell.borrow();
    let session = borrow.core.as_ref()?.session()?;
    Some(<S as SessionKeys>::session_id(&session.seal).clone())
}
