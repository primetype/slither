//! `tokio_util::codec` framing over a bidirectional stream. Requires the
//! `codec` feature (which implies `sink`).
//!
//! Two constructors on [`Connection`]: [`framed_bi`](Connection::framed_bi)
//! opens a stream and [`accept_framed_bi`](Connection::accept_framed_bi)
//! accepts one, each wrapped in [`Framed`] with your codec. Each is exactly
//! `Framed::new(conn.open_bi().await?, codec)` (or `accept_bi`); they exist
//! to save the import. This works because [`BiStream`] implements
//! `AsyncRead` and `AsyncWrite` (see [`compat::io`](crate::compat::io)).
//!
//! ```no_run
//! # async fn demo<S: slither::packet::SessionKeys>(
//! #     conn: &slither::shell::Connection<S>,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use futures_util::{SinkExt, StreamExt};
//! use tokio_util::codec::LinesCodec;
//!
//! let mut lines = conn.framed_bi(LinesCodec::new()).await?;
//! lines.send("hello").await?;
//! let reply = lines.next().await;
//! # Ok(())
//! # }
//! ```
//!
//! Back-pressure is `Framed`'s own: it reads from the stream only when
//! polled, and its writes wait for the peer's flow-control credit.
//!
//! For one direction only, use
//! `FramedWrite::new(conn.open_uni().await?, codec)` or
//! `FramedRead::new(conn.accept_uni().await?, codec)` directly.

use tokio_util::codec::Framed;

use crate::error::ConnectionLost;
use crate::packet::SessionKeys;
use crate::shell::{BiStream, Connection};

impl<S: SessionKeys> Connection<S> {
    /// `Framed::new(self.open_bi().await?, codec)`.
    ///
    /// Opens one bidirectional stream and wraps it in `codec`. Waits for
    /// the peer's stream-count allowance exactly as
    /// [`open_bi`](Self::open_bi) does, and is cancel-safe for the same
    /// reason: a dropped future has opened no stream.
    ///
    /// `C` carries **no bound** here — `Framed::new` requires none. The
    /// [`Encoder`](tokio_util::codec::Encoder)/[`Decoder`](tokio_util::codec::Decoder)
    /// bounds appear on `Framed`'s own `Sink`/`Stream` impls, where you meet
    /// them at the call that sends or receives.
    pub async fn framed_bi<C>(&self, codec: C) -> Result<Framed<BiStream<S>, C>, ConnectionLost> {
        Ok(Framed::new(self.open_bi().await?, codec))
    }

    /// `Framed::new(self.accept_bi().await?, codec)`.
    ///
    /// Claims the next peer-opened bidirectional stream — FIFO, in open
    /// order — and wraps it in `codec`. [`accept_bi`](Self::accept_bi)'s
    /// terms in every respect: a stream the peer opened before the
    /// connection died is still handed over.
    pub async fn accept_framed_bi<C>(
        &self,
        codec: C,
    ) -> Result<Framed<BiStream<S>, C>, ConnectionLost> {
        Ok(Framed::new(self.accept_bi().await?, codec))
    }
}
