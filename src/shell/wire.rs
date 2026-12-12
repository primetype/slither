//! The datagram substrate an endpoint runs over: the [`Wire`] trait.

use std::net::SocketAddr;

/// The datagram substrate an endpoint runs over.
///
/// slither implements it for `tokio::net::UdpSocket` (on every target
/// except wasm). Implement it yourself for your own socket options, a
/// dual-stack or per-interface arrangement, a tunnel, or a simulator. Either
/// way, hand it to [`EndpointBuilder::wire`](super::EndpointBuilder::wire).
///
/// # What an implementation provides
///
/// - [`send_to`](Wire::send_to) sends one whole datagram to `addr`, and
///   [`recv_from`](Wire::recv_from) receives one whole datagram with its
///   source address. Datagram semantics: no stream framing, no ordering or
///   delivery guarantee. Loss, duplication and reordering are the
///   protocol's business, not the wire's.
/// - **Both methods take `&self`**: the one driver task owns the wire and
///   drives both directions from it, so no handle duplication or socket
///   clone is needed.
/// - **It need not be `Send`**, nor need the futures its methods return.
///   The driver is a single `!Send` task; do not add a `Send` bound here or
///   on anything that drives a `Wire`.
/// - It should not trace or retry its own failures; return the error.
///
/// `testutil::FlakyWire` (feature `test-util`) is an in-memory `Wire` that
/// loses, delays, duplicates and reorders on request, and can inject send
/// failures; with tokio's paused clock it drives every protocol timer
/// without a kernel, a port or a sleep.
///
/// # A failing `send_to` is traced, not acted on
///
/// When `send_to` returns `Err`, the driver traces it under `slither::io`
/// with the destination address and the error. It does **not** close the
/// connection, fail any call, or produce a notification: liveness is
/// decided by what is received, and an error such as `ENETUNREACH` often
/// comes just before the host roams to a working path, not after the
/// connection has died.
///
/// # Not dyn-compatible
///
/// The methods are `async fn` in trait, so the returned future is `Send`
/// exactly when the implementation's is: `!Send` is admitted rather than
/// required. The price is that there is no `Box<dyn Wire>`; the wire is a
/// type parameter. [`EndpointBuilder<I, W>`](super::EndpointBuilder)
/// carries the `W`, and [`build`](super::EndpointBuilder::build) moves the
/// wire into the spawned driver, so the built
/// [`Endpoint<I>`](super::Endpoint) names only its identity.
// The `async_fn_in_trait` lint warns that callers cannot add a `+ Send`
// bound to the returned futures. A `!Send` wire must be admitted, so the
// warning is the design working, not a defect.
#[allow(async_fn_in_trait)]
pub trait Wire {
    /// Send `buf` to `addr`, returning the bytes written.
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize>;
    /// Receive one datagram into `buf`, returning its length and source.
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
}

// Target-gated, not feature-gated: on wasm there is no UDP socket to wrap
// and tokio's `net` feature does not compile, so the impl (and the `net`
// dependency, see Cargo.toml) exists everywhere except wasm.
#[cfg(not(target_family = "wasm"))]
impl Wire for tokio::net::UdpSocket {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        tokio::net::UdpSocket::send_to(self, buf, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        tokio::net::UdpSocket::recv_from(self, buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The blanket impl over a real socket is not a fiction: two kernel
    /// sockets exchange a datagram each way through the **trait** methods.
    ///
    /// It touches the kernel, so it runs without a paused clock: a real
    /// socket needs a real reactor.
    #[tokio::test]
    async fn udp_socket_round_trip() {
        use tokio::net::UdpSocket;

        let a = UdpSocket::bind("127.0.0.1:0").await.expect("bind a");
        let b = UdpSocket::bind("127.0.0.1:0").await.expect("bind b");
        let addr_a = a.local_addr().expect("local_addr a");
        let addr_b = b.local_addr().expect("local_addr b");

        // a → b, through the trait.
        let sent = Wire::send_to(&a, b"ping", addr_b).await.expect("send a→b");
        assert_eq!(sent, 4);

        let mut buf = [0u8; 64];
        let (n, from) = Wire::recv_from(&b, &mut buf).await.expect("recv at b");
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from, addr_a);

        // b → a, through the trait.
        let sent = Wire::send_to(&b, b"pong", addr_a).await.expect("send b→a");
        assert_eq!(sent, 4);

        let (n, from) = Wire::recv_from(&a, &mut buf).await.expect("recv at a");
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from, addr_b);
    }

    /// A compile-fence: a `Wire` need not be `Send`, and neither must any
    /// generic helper that drives one.
    ///
    /// `NotSend` holds an `Rc`, so it is `!Send`. If a `Send` bound is ever
    /// added to [`Wire`], to its methods' futures, or to `drive` below,
    /// **this test stops compiling**. It should never be deleted.
    #[tokio::test]
    async fn a_wire_need_not_be_send() {
        struct NotSend(#[allow(dead_code)] std::rc::Rc<()>);

        impl Wire for NotSend {
            async fn send_to(&self, buf: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
                buf[..2].copy_from_slice(b"hi");
                Ok((2, "127.0.0.1:1".parse().expect("literal addr")))
            }
        }

        // No `Send` bound here, and none may ever be added.
        async fn drive<W: Wire>(w: &W) -> std::io::Result<usize> {
            let mut buf = [0u8; 8];
            let (n, _from) = w.recv_from(&mut buf).await?;
            w.send_to(&buf[..n], "127.0.0.1:1".parse().expect("literal addr"))
                .await
        }

        let w = NotSend(std::rc::Rc::new(()));
        assert_eq!(drive(&w).await.expect("drive"), 2);

        // And the fence proper: `w` is genuinely `!Send`, so the future
        // above could not have been made `Send` by accident.
        fn _assert_not_send_is_still_a_wire<W: Wire>() {}
        _assert_not_send_is_still_a_wire::<NotSend>();
    }
}
