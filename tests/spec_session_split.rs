//! Acceptance tests for seam part one, the session split (CONTRACT-SG1
//! section 5.2, slice SG1), through the public API only.
//!
//! Ruling 307 (2): "`Connection` stays one type for both families:
//! `Connection`, the streams and the compat adapters are re-bounded on a
//! session trait split out of `Handshake`". The trait is
//! `slither::packet::SessionKeys`; `Handshake` keeps its name and requires
//! it.
//!
//! * T4: code bounded `S: Handshake`, written as a consumer writes it
//!   today, compiles unchanged; and the path break's two doc examples (T5)
//!   are present on `SessionKeys`'s documentation.
//! * T6: `Connection`, the streams and the compat adapters accept a type
//!   bounded `S: SessionKeys` with **no** `Handshake` bound.
//!
//! Both are compile-time pins: the runtime half of each test only names
//! the function items, so that each is instantiated. No `test-util`.

// ═══════════════════════════════════════════════════════════════════════
// T4 — code bounded `S: Handshake` compiles unchanged
// ═══════════════════════════════════════════════════════════════════════

/// Consumer code as it is written against the base, untouched: bounded
/// `S: Handshake` only, importing only `slither::packet::Handshake` and
/// `slither::packet::handshake::PublicKeyFor` (plus the shell's
/// `Connection` it is about).
mod handshake_bounded {
    use slither::packet::Handshake;
    use slither::packet::handshake::PublicKeyFor;
    use slither::shell::Connection;

    /// `S::Seal` shorthand through the `Handshake` bound.
    pub fn seal_slot<S: Handshake>(seal: Option<S::Seal>) -> bool {
        seal.is_none()
    }

    /// `S::next_counter` through the `Handshake` bound.
    pub fn next_counter_of<S: Handshake>(seal: &S::Seal) -> u64 {
        S::next_counter(seal)
    }

    /// `remote_static()` is still `PublicKeyFor<S>` on a `Handshake`
    /// suite: compiles only if `Handshake` pins the session trait's
    /// peer-key type to the curve's public key.
    pub fn f<S: Handshake>(c: &Connection<S>) -> PublicKeyFor<S> {
        c.remote_static()
    }

    /// `session_id()` on a `Handshake`-bounded connection.
    pub fn session_id_of<S: Handshake>(c: &Connection<S>) -> slither::SessionId {
        c.session_id()
    }

    /// A downstream trait implemented for `Connection<S: Handshake>`.
    pub trait PeerKey {
        type Key;
        fn peer_key(&self) -> Self::Key;
    }

    impl<S: Handshake> PeerKey for Connection<S> {
        type Key = PublicKeyFor<S>;
        fn peer_key(&self) -> PublicKeyFor<S> {
            self.remote_static()
        }
    }

    /// Names the downstream impl at a concrete suite.
    pub fn implements_peer_key<T: PeerKey>() {}
}

/// T4. Handshake-bounded consumer code compiles unchanged, and the two
/// doc examples that show the path break (T5, the implementer's, on
/// `SessionKeys`'s documentation in src/packet/handshake.rs) exist: the
/// `<S as Handshake>::Seal` path inside a `compile_fail` block, the
/// `<S as SessionKeys>::Seal` path beside it.
#[test]
fn handshake_bounded_code_compiles_unchanged() {
    use handshake_bounded::{f, implements_peer_key, next_counter_of, seal_slot, session_id_of};
    use slither::packet::ReferenceSuite;
    use slither::shell::Connection;

    // Instantiate every item at the reference suite; call the cheap one.
    let _ = f::<ReferenceSuite>;
    let _ = session_id_of::<ReferenceSuite>;
    let _ = next_counter_of::<ReferenceSuite>;
    implements_peer_key::<Connection<ReferenceSuite>>();
    let _ = <Connection<ReferenceSuite> as handshake_bounded::PeerKey>::peer_key;
    assert!(seal_slot::<ReferenceSuite>(None));

    // T5's presence.
    const HANDSHAKE_RS: &str = include_str!("../src/packet/handshake.rs");
    const THROUGH_HANDSHAKE: &str = "type SealOf<S> = <S as slither::packet::Handshake>::Seal;";
    const THROUGH_SESSION: &str = "type SealOf<S> = <S as slither::packet::SessionKeys>::Seal;";
    assert!(
        HANDSHAKE_RS.contains(THROUGH_HANDSHAKE),
        "handshake.rs lacks the failing example's line"
    );
    assert!(
        HANDSHAKE_RS.contains(THROUGH_SESSION),
        "handshake.rs lacks the passing example's line"
    );
    assert!(
        HANDSHAKE_RS.contains("compile_fail"),
        "handshake.rs lacks a compile_fail fence"
    );

    // The Handshake path is the one inside the compile_fail block, and the
    // SessionKeys path is outside it.
    let lines: Vec<&str> = HANDSHAKE_RS.lines().collect();
    let open = lines
        .iter()
        .position(|l| l.contains("```compile_fail"))
        .expect("a ```compile_fail fence line");
    let close = open
        + 1
        + lines[open + 1..]
            .iter()
            .position(|l| l.contains("```"))
            .expect("the compile_fail block closes");
    let inside = &lines[open + 1..close];
    assert!(
        inside.iter().any(|l| l.contains(THROUGH_HANDSHAKE)),
        "the `<S as Handshake>::Seal` example is not the compile_fail one"
    );
    assert!(
        !inside.iter().any(|l| l.contains(THROUGH_SESSION)),
        "the `<S as SessionKeys>::Seal` example is inside the compile_fail block"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// T6 — Connection, the streams and the adapters are bounded on SessionKeys
// ═══════════════════════════════════════════════════════════════════════

/// Every function here is bounded `S: SessionKeys + 'static` and names no
/// `Handshake`: each compiles only if the public type it names is bounded
/// on the session trait.
mod session_bounded {
    use slither::packet::SessionKeys;
    use slither::shell::{BiStream, Connection, RecvStream, SendStream};

    pub fn peer_of<S: SessionKeys + 'static>(c: &Connection<S>) -> S::RemoteStatic {
        c.remote_static()
    }

    pub fn sid_of<S: SessionKeys + 'static>(c: &Connection<S>) -> slither::SessionId {
        c.session_id()
    }

    pub fn streams<S: SessionKeys + 'static>(
        _: &SendStream<S>,
        _: &RecvStream<S>,
        _: &BiStream<S>,
    ) {
    }

    // compat::io, no feature: AsyncWrite / AsyncRead on the streams.
    fn w<T: tokio::io::AsyncWrite>() {}
    fn r<T: tokio::io::AsyncRead>() {}

    pub fn io<S: SessionKeys + 'static>() {
        w::<SendStream<S>>();
        r::<RecvStream<S>>();
        w::<BiStream<S>>();
        r::<BiStream<S>>();
    }

    // Naming a type checks only its declaration's bound; each impl carries
    // its own, so each impl is named by what it provides. A type named
    // here and an impl of it left on `S: Handshake` would otherwise pass.
    fn debug<T: std::fmt::Debug>() {}

    /// The shell's own impls: one public method of each inherent impl,
    /// and `Debug` on the connection and the three streams.
    pub fn shell_impls<S: SessionKeys + 'static>() {
        let _ = Connection::<S>::close;
        let _ = SendStream::<S>::id;
        let _ = RecvStream::<S>::id;
        let _ = BiStream::<S>::split;
        debug::<Connection<S>>();
        debug::<SendStream<S>>();
        debug::<RecvStream<S>>();
        debug::<BiStream<S>>();
    }

    #[cfg(feature = "sink")]
    fn stream<T: futures_core::Stream>() {}

    #[cfg(feature = "sink")]
    fn sink_of<T: futures_sink::Sink<Vec<u8>>>() {}

    #[cfg(feature = "sink")]
    pub fn sink<S: SessionKeys + 'static>(
        _: Option<slither::compat::Messages<'_, S>>,
        _: Option<slither::compat::MessageSink<'_, S>>,
    ) {
        use slither::compat::{
            DatagramSink, Datagrams, IncomingBi, IncomingUni, MessageSink, Messages, Notifications,
        };

        // compat::stream's constructors on `Connection`.
        let _ = Connection::<S>::messages;
        let _ = Connection::<S>::datagrams;
        let _ = Connection::<S>::incoming_bi;
        let _ = Connection::<S>::incoming_uni;
        let _ = Connection::<S>::notifications;
        let _ = Connection::<S>::message_sink;
        let _ = Connection::<S>::datagram_sink;

        // What each adapter is for.
        stream::<Messages<'static, S>>();
        stream::<Datagrams<'static, S>>();
        stream::<IncomingBi<'static, S>>();
        stream::<IncomingUni<'static, S>>();
        stream::<Notifications<'static, S>>();
        sink_of::<MessageSink<'static, S>>();
        sink_of::<DatagramSink<'static, S>>();

        debug::<Messages<'static, S>>();
        debug::<Datagrams<'static, S>>();
        debug::<IncomingBi<'static, S>>();
        debug::<IncomingUni<'static, S>>();
        debug::<Notifications<'static, S>>();
        debug::<MessageSink<'static, S>>();
        debug::<DatagramSink<'static, S>>();
    }

    #[cfg(feature = "codec")]
    pub fn codec<S: SessionKeys + 'static>() {
        // The codec's `C` carries no bound, so `()` instantiates it.
        let _ = Connection::<S>::framed_bi::<()>;
        let _ = Connection::<S>::accept_framed_bi::<()>;
    }

    #[cfg(feature = "tower")]
    fn service<T: tower_service::Service<()>>() {}

    #[cfg(feature = "tower")]
    fn future<T: std::future::Future>() {}

    #[cfg(feature = "tower")]
    pub fn tower<S: SessionKeys + 'static>() {
        use slither::compat::{OpenBi, OpenBiOwned};

        service::<Connection<S>>();
        service::<&'static Connection<S>>();
        future::<OpenBi<'static, S>>();
        future::<OpenBiOwned<S>>();
        debug::<OpenBi<'static, S>>();
        debug::<OpenBiOwned<S>>();
    }
}

/// T6. `Connection`, `SendStream`, `RecvStream`, `BiStream`, their
/// inherent and `Debug` impls, the `AsyncRead`/`AsyncWrite` impls and
/// (under their features) the compat adapters with their constructors and
/// their `Stream`, `Sink`, `Future` and `Debug` impls, the codec methods
/// and the tower `Service` accept `S: SessionKeys` alone.
#[test]
fn connection_streams_and_adapters_are_bounded_on_the_session_trait() {
    use session_bounded::{io, peer_of, shell_impls, sid_of, streams};
    use slither::packet::ReferenceSuite;

    let _ = peer_of::<ReferenceSuite>;
    let _ = sid_of::<ReferenceSuite>;
    let _ = streams::<ReferenceSuite>;
    io::<ReferenceSuite>();
    shell_impls::<ReferenceSuite>();

    #[cfg(feature = "sink")]
    session_bounded::sink::<ReferenceSuite>(None, None);

    #[cfg(feature = "codec")]
    session_bounded::codec::<ReferenceSuite>();

    #[cfg(feature = "tower")]
    session_bounded::tower::<ReferenceSuite>();
}
