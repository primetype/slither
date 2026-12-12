//! Adapters that give slither's handles the shapes the async ecosystem
//! consumes: `tokio::io`, `futures`, `tokio_util::codec` and `tower`.
//!
//! This module adds no protocol behaviour and no state. Each adapter calls
//! an existing verb of [`Connection`](crate::shell::Connection),
//! [`Endpoint`](crate::shell::Endpoint) or a stream handle, so the adapter
//! and the verb behave identically.
//!
//! # What is here
//!
//! | Module | Cargo feature | What it gives you |
//! |---|---|---|
//! | [`io`] | none (always on) | `AsyncRead`/`AsyncWrite` on [`SendStream`](crate::shell::SendStream), [`RecvStream`](crate::shell::RecvStream) and [`BiStream`](crate::shell::BiStream); `From<ReadError>`/`From<WriteError>` for [`std::io::Error`] |
//! | [`rt`] | none (always on) | [`block_on`]: a current-thread runtime inside a `LocalSet` |
//! | `stream` | `sink` | `futures` `Stream`s over messages, datagrams, accepted streams, notifications and introductions; `Sink`s for messages and datagrams |
//! | `codec` | `codec` (implies `sink`) | `Connection::framed_bi` / `accept_framed_bi`: a `tokio_util::codec::Framed` over a new or accepted bidirectional stream |
//! | `tower` | `tower` | `tower_service::Service` impls (one bidirectional stream per call) and `serve` |
//!
//! A `Connection` multiplexes many streams, so the byte-oriented
//! `AsyncRead`/`AsyncWrite` impls are on the stream handles, never on the
//! connection:
//!
//! ```no_run
//! # async fn demo<S: slither::packet::SessionKeys>(
//! #     conn: &slither::shell::Connection<S>,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! let mut stream = conn.open_bi().await?;
//! stream.write_all(b"request").await?;
//! stream.shutdown().await?; // FIN, then wait for the peer's acknowledgement
//! let mut reply = Vec::new();
//! stream.read_to_end(&mut reply).await?;
//! # Ok(())
//! # }
//! ```
//!
//! The adapter types are named from `slither::compat::*`; they are not in
//! [`slither::prelude`](crate::prelude). [`block_on`] is the exception: it
//! is in the prelude, because it is the first thing a program needs.
//!
//! # Back-pressure: an adapter takes one item, and only when polled
//!
//! Every `Stream` here claims at most one item, from inside `poll_next`. No
//! adapter prefetches, spawns a read-ahead task or keeps a queue. Until you
//! poll, data stays in the connection, where flow control limits it, so a
//! slow consumer slows its peer instead of growing memory on this side. The
//! one buffer in this module is `MessageSink`'s single pending payload,
//! which `Sink`'s protocol requires on the send side.
//!
//! Writes are bounded the same way: `poll_write` accepts only what the
//! peer's flow-control credit admits and returns `Pending` until credit
//! arrives.
//!
//! # `Result`-carrying streams never end
//!
//! Every `Stream` here whose item is a `Result` yields
//! `Some(Err(ConnectionLost))` for as long as it is polled after the
//! connection dies, and never `None`: that keeps the reason for the death
//! available. **A bare `while let Some(_) = s.next().await` spins**; stop on
//! the first error, for example with
//! `.take_while(|r| std::future::ready(r.is_ok()))`. `Incoming` is the
//! exception: its item is not a `Result`, and its `None` means the endpoint
//! is closed.
//!
//! # Adapters borrow their handle
//!
//! Neither [`Connection`](crate::shell::Connection) nor
//! [`Endpoint`](crate::shell::Endpoint) is `Clone`, and dropping a
//! connection's last handle performs `close(NO_ERROR, "")`, so an adapter
//! that owned its handle would change when the connection ends. Every
//! adapter therefore borrows and carries a lifetime. A borrowed adapter
//! cannot be moved into `spawn_local`: move the handle into the task and
//! build the adapter inside it.
//!
//! The one exception is `OpenBiOwned` in the `tower` module, which exists
//! because `tower`'s boxed services require `'static`. It holds a counted
//! handle to the connection, so the last-handle rule still applies.
//!
//! # No `Send` bound
//!
//! Nothing here requires `Send`. The endpoint's driver is `!Send` by design
//! (a static key held in hardware, such as an iOS Secure Enclave key, is
//! not `Send`), and the driver is spawned with `spawn_local`.

pub mod io;
pub mod rt;

pub use self::rt::block_on;

#[cfg(feature = "sink")]
pub mod stream;

#[cfg(feature = "sink")]
pub use self::stream::{
    DatagramSink, Datagrams, Incoming, IncomingBi, IncomingUni, MessageSink, Messages,
    Notifications,
};

#[cfg(feature = "codec")]
pub mod codec;

#[cfg(feature = "tower")]
pub mod tower;

#[cfg(feature = "tower")]
pub use self::tower::{Connect, OpenBi, OpenBiOwned, serve};
