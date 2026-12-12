//! Every error type slither returns, one per family of verbs.
//!
//! | Type | Returned by |
//! |---|---|
//! | [`ConnectError`] | [`Endpoint::connect`](crate::shell::Endpoint::connect), `connect_with`, and the [`Connecting`](crate::shell::Connecting) future |
//! | [`IntroError`] | [`Intro::read_identity`](crate::shell::Intro::read_identity), inside a [`ReadIdentityError`](crate::shell::ReadIdentityError) |
//! | [`AuthError`] | [`Claimed::authenticate`](crate::shell::Claimed::authenticate), `authenticate_with`, and on KEM suites `check_claim` / `check_claim_with` |
//! | [`AcceptError`] | [`Proven::accept`](crate::shell::Proven::accept), and [`CheckedClaim::answer`](crate::shell::CheckedClaim::answer) on KEM suites |
//! | [`ConnectionLost`] | [`Connection::closed`](crate::shell::Connection::closed), stream opens and accepts, `recv_message`, `recv_datagram`, and inside the four types below |
//! | [`WriteError`] | stream `write`, `finish` and `acked` |
//! | [`ReadError`] | stream `read` |
//! | [`MessageError`] | `send_message` |
//! | [`DatagramError`] | `send_datagram` |
//! | [`ConfigError`] | [`Connection::set_persistent_keepalive`](crate::shell::Connection::set_persistent_keepalive), [`Config::with_flow_windows`](crate::config::Config::with_flow_windows) |
//!
//! All are `Clone + PartialEq + Eq + Send + Sync` plain data, so they can be
//! sent across threads and compared in tests. `?` converts each into
//! `Box<dyn std::error::Error>`, and a [`ConnectionLost`] into each of the
//! four data-path types that embed it.
//!
//! # Matching
//!
//! Every type except [`WriteError`] is an exhaustive enum: match it without
//! a `_` arm, and a variant added in a future release becomes a compile
//! error at your match instead of falling silently into a branch written for
//! the others. [`WriteError`] is `#[non_exhaustive]` because it is expected
//! to gain a `Stopped` variant when STOP_SENDING support is added.
//!
//! # Local faults
//!
//! The three `Local` variants ([`ConnectError::Local`], [`IntroError::Local`]
//! and [`AuthError::Local`]) mean **your own** identity provider failed, for
//! example a locked hardware key. They carry no detail, because
//! [`Identity::Error`](crate::identity::Identity::Error) need not be `Send`
//! or `Clone`; the provider's error, and the verb that met it, are logged as
//! a `tracing` event on target `slither::io`.

/// Why an outbound dial did not produce a connection.
///
/// Returned by `connect()` / `connect_with()` immediately, or by awaiting the
/// [`Connecting`](crate::shell::Connecting) future. The driver keeps running
/// while a `Connecting` lives, and dropping one cancels the dial, so there is
/// no "endpoint dropped" case.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// This endpoint already has a connection to that peer's static key, or
    /// holds a session from a crossed dial that `accept()` has not yet
    /// delivered. The existing connection is untouched.
    ///
    /// To reconnect, `close()` the old connection, await `closed()`, drop it,
    /// then dial again (see the [crate docs](crate#before-you-integrate)).
    #[error("a connection to this static already exists")]
    AlreadyConnected,
    /// The dial was retried until it gave up (`HANDSHAKE_GIVEUP`, 90 s, on the
    /// classical suites) without an answer.
    ///
    /// The peer is unreachable, not listening, or rejecting you: a wrong address,
    /// a wrong static key, a different suite or a mismatched pre-shared key all
    /// look the same from here. Check those, then retry later.
    #[error("the initial connect gave up after HANDSHAKE_GIVEUP")]
    TimedOut,
    /// **Our own** [`Identity::open`] failed (a locked or biometrics-gated
    /// enclave, a hardware fault, a provider momentarily unavailable). The peer
    /// is not at fault.
    ///
    /// Reported only when the dial ends without ever having sent a message 1: a
    /// dial whose first attempt failed and whose second succeeded is not a local
    /// failure, and one that sent and was not answered is
    /// [`TimedOut`](ConnectError::TimedOut). Retry once the provider is
    /// available; the provider's own error is on the `slither::io` trace target.
    ///
    /// [`Identity::open`]: crate::identity::Identity::open
    #[error("our own identity provider failed to open")]
    Local,
}

/// Why reading a parked introduction failed, at
/// [`Intro::read_identity`](crate::shell::Intro::read_identity).
///
/// None of these say the peer misbehaved. Dropping the `Intro` is always a
/// silent refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntroError {
    /// The parked introduction is no longer queued: almost always it outlived
    /// `INTRO_TTL` (15 s) before you read it.
    ///
    /// It also covers a chain already spent, and an eviction the queue no longer
    /// remembers (see [`Evicted`](IntroError::Evicted)); the `slither::policy`
    /// trace target records every eviction. Read introductions promptly; the
    /// peer's next retry arrives as a new `Intro`.
    #[error("the parked introduction is no longer queued")]
    Expired,
    /// The parked introduction was **evicted under queue pressure**: the
    /// per-source cap or the global cap displaced it before its TTL.
    ///
    /// This is a fact about load, not latency: you are at your introduction-queue
    /// cap (see [`Config::with_intro_queue_cap`](crate::config::Config::with_intro_queue_cap)).
    /// Retrying the peer immediately is reasonable, where after
    /// [`Expired`](IntroError::Expired) backing off is.
    ///
    /// **It never says the peer misbehaved**: under a flood a genuine initiator
    /// can lose its slot to an attacker's arrival, so, like
    /// [`AuthError::Replay`], this is evidence about *our* queue only.
    ///
    /// Reported while the queue still remembers the eviction, which it does for
    /// as many evictions as it has slots; later, the miss reports `Expired`. The
    /// record is bounded on purpose: unbounded state keyed on eviction would be
    /// reachable by the very flood the cap exists to survive.
    #[error("the parked introduction was evicted under intro-queue pressure")]
    Evicted,
    /// The initiation belonged to one of our own pending outbound dials (a
    /// simultaneous open) and that dial consumed it. Nothing to do: drop the
    /// `Intro`; the dial completes or fails on its own.
    #[error("the initiation belonged to a pending outbound dial and was consumed")]
    Internal,
    /// The introduction's message 1 is structurally unreadable.
    ///
    /// **The peer's bytes are at fault and the verdict is final**: one DH is
    /// spent, the entry is discarded, and its queue slot is freed (keeping it
    /// would hand an attacker a per-source slot for the price of unreadable
    /// bytes). Drop the `Intro`. Contrast [`Local`](IntroError::Local), where
    /// the fault is ours.
    #[error("the introduction's msg1 is structurally unreadable")]
    Malformed,
    /// **Our own** provider failed at the read: [`Identity::open`] or the
    /// responder state it feeds could not be built, or, on a KEM suite, the
    /// decapsulation itself failed.
    ///
    /// **The peer's bytes are not at fault, and the entry usually stays parked.**
    /// When it does, [`Intro::read_identity`] hands the [`Intro`] back beside this
    /// variant (see `ReadIdentityError::into_retry`): retry once the provider is
    /// available (a locked enclave is transient), or drop it to refuse in
    /// silence. A retry reads the entry's newest bytes.
    ///
    /// **On a KEM suite, decapsulation faults are bounded**: two retries after
    /// the first attempt. The next read past the bound discards the entry and
    /// reports this variant with no handle, so `Local` without a handle means a
    /// retry cannot succeed. An `open()` or responder-build fault is never
    /// counted and never discards the entry; on the classical suites no bound
    /// applies. An entry that stays parked lives until it is consumed, dropped,
    /// evicted or expires (`INTRO_TTL`).
    ///
    /// It is never reported as [`Malformed`](IntroError::Malformed), which would
    /// blame the remote peer. The provider's own error is on the `slither::io`
    /// trace target.
    ///
    /// [`Identity::open`]: crate::identity::Identity::open
    /// [`Intro::read_identity`]: crate::shell::Intro::read_identity
    /// [`Intro`]: crate::shell::Intro
    #[error("our own identity provider failed to open")]
    Local,
    /// The endpoint's driver task stopped (the endpoint was dropped). Nothing
    /// more can happen on it.
    #[error("the endpoint driver stopped")]
    EndpointDropped,
}

/// Why the authentication rung of a staged accept failed:
/// [`Claimed::authenticate`](crate::shell::Claimed::authenticate) /
/// `authenticate_with`, or on a KEM suite
/// [`Claimed::check_claim`](crate::shell::Claimed::check_claim) /
/// `check_claim_with`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The timestamp guard rejected this initiation as a replay: its timestamp is
    /// not newer than one already seen for that static key.
    ///
    /// **This says the initiation is not fresh. It never says the peer
    /// misbehaved.**
    ///
    /// On the classical suites the static is genuinely **proven** when this
    /// arrives, which makes it look like trustworthy evidence about that peer.
    /// It is not. Anyone who has seen the peer's bytes can replay them:
    ///
    /// - a passive observer captures a genuine initiation off the wire (mac1 is
    ///   keyed on **our** public static, so nothing in it is secret or bound to
    ///   the sender's address);
    /// - it replays those bytes at us from any address. They park and
    ///   authenticate, because they are real, and only then does the guard find
    ///   the timestamp stale;
    /// - the application gets `Replay`, attributed to a peer that sent nothing.
    ///   A peer with a live connection to us keeps its guard entry, so the
    ///   rejection is reliable, and a captured retry train (about eighteen
    ///   initiations over `HANDSHAKE_GIVEUP`) supplies fresh bytes for as long as
    ///   the attacker likes.
    ///
    /// So an application that denylists, rate-limits or alerts on this variant
    /// punishes the victim, on demand, from one captured packet (see
    /// [the crate docs](crate#before-you-integrate), item 2).
    ///
    /// **On the KEM suites** (`pqIK`, `pqIKpsk1`) this arrives from
    /// [`check_claim`](crate::shell::Claimed::check_claim), where the static is
    /// **not** proven: the guard reads the claimed timestamp, so this says even
    /// less about the claimed peer.
    ///
    /// What to do: drop the attempt. Retry, back off or ignore; do not attribute.
    #[error("the timestamp guard rejected this initiation as a replay")]
    Replay,
    /// The handshake failed to authenticate.
    ///
    /// This is a **security signal**, and deliberately carries no detail: you
    /// learn that authentication failed, never why.
    ///
    /// **On the KEM suites** it comes from `check_claim` and means hiss could not
    /// complete message 1: a tampered tail on `pqIK`, and a tampered tail or a
    /// wrong pre-shared key on `pqIKpsk1`. A tampered tail can be anyone's
    /// tampering with a genuine message 1, so do not attribute it to the claimed
    /// static.
    ///
    /// What to do: drop the attempt. Log it as a possible attack, not as a
    /// verdict on the claimed peer.
    #[error("the handshake failed to authenticate")]
    HandshakeFailed,
    /// The parked introduction is no longer queued: it outlived `INTRO_TTL`, or
    /// the queue's caps evicted it first.
    ///
    /// Unlike [`IntroError`], this type does not separate eviction from expiry;
    /// if you need the distinction, read it from the [`IntroError`] that
    /// [`read_identity()`] reports, or from the `slither::policy` trace target.
    /// The peer's next retry arrives as a new `Intro`.
    ///
    /// [`read_identity()`]: crate::shell::Intro::read_identity
    #[error("the parked introduction is no longer queued")]
    Expired,
    /// **Our own** provider failed, as for [`IntroError::Local`], but no handle
    /// comes back with this one.
    ///
    /// `authenticate()` can perform a read that was skipped, and so meet the same
    /// local fault. Through the shell this does not occur in practice: the
    /// shell's `authenticate` runs only on a chain whose read has already
    /// succeeded. Without this variant a locked enclave would surface as
    /// [`HandshakeFailed`](AuthError::HandshakeFailed), reporting the peer as an
    /// attacker. The provider's own error is on the `slither::io` trace target.
    #[error("our own identity provider failed to open")]
    Local,
    /// The endpoint's driver task stopped (the endpoint was dropped). Nothing
    /// more can happen on it.
    #[error("the endpoint driver stopped")]
    EndpointDropped,
}

/// Why the final rung of a staged accept failed:
/// [`Proven::accept`](crate::shell::Proven::accept), or on a KEM suite
/// [`CheckedClaim::answer`](crate::shell::CheckedClaim::answer).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcceptError {
    /// No initiation is parked for this static any more, or it cannot replace
    /// the connection that already holds the static.
    ///
    /// An initiation replaces an existing connection only when that connection
    /// was one we **accepted** and the new initiation's timestamp is strictly
    /// greater. A connection we **dialled** cannot be replaced this way; it ends
    /// at its liveness deadline instead. The existing connection is untouched.
    /// Drop the attempt and keep accepting.
    #[error("no initiation is parked for this static, or it fails the replacement basis")]
    Stale,
    /// The endpoint's driver task stopped (the endpoint was dropped). Nothing
    /// more can happen on it.
    #[error("the endpoint driver stopped")]
    EndpointDropped,
}

/// Why a connection ended.
///
/// Every holder sees the same value: [`Connection::closed`](crate::shell::Connection::closed)
/// resolves with it, every notification stream ends with it, every later
/// verb call returns it, and [`WriteError`], [`ReadError`], [`MessageError`]
/// and [`DatagramError`] embed it. That is why it is `Clone`. Whatever the
/// variant, data the connection had not delivered is lost; dial again if you
/// still need the peer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectionLost {
    /// No authenticated packet arrived within the dead timeout (25 s by default;
    /// see [`TimingProfile`](crate::config::TimingProfile)). The peer is gone,
    /// the path is broken, or the connection carried no traffic at all. For a
    /// link that must stay open while idle, see
    /// [`Connection::set_persistent_keepalive`](crate::shell::Connection::set_persistent_keepalive).
    #[error("no authenticated packet arrived before the connection's dead timeout")]
    TimedOut,
    /// The connection's send counter is exhausted, so it cannot seal another
    /// packet. Dial again for a fresh session.
    #[error("the send counter is exhausted")]
    NonceExhausted,
    /// Closed by this application, through `close()`.
    #[error("closed by this application")]
    LocallyClosed,
    /// Closed by the peer, with the code and reason it sent.
    ///
    /// `reason` is bounded at `CLOSE_REASON_MAX` bytes by the wire, so cloning it
    /// is cheap.
    #[error("closed by the peer: code {code}")]
    PeerClosed {
        /// The application or transport error code the peer sent.
        code: u64,
        /// The peer's reason phrase, at most `CLOSE_REASON_MAX` bytes.
        reason: Vec<u8>,
    },
    /// Torn down locally because the peer violated the protocol; `code` is the
    /// transport error code sent to it in the CLOSE (see
    /// [`constants`](crate::constants)). Points at a bug or an incompatible peer.
    #[error("torn down after a protocol violation: code {code}")]
    ProtocolViolation {
        /// The transport error code sent to the peer in the CLOSE.
        code: u64,
    },
    /// Replaced by a newer connection from the same static: the peer (typically
    /// after a restart) dialled again and that initiation was accepted. Use the
    /// new connection.
    #[error("replaced by a newer connection from the same static")]
    Replaced,
    /// The endpoint's driver task stopped (the endpoint was dropped). Nothing
    /// more can happen on it.
    #[error("the endpoint driver stopped")]
    EndpointDropped,
}

/// Why a stream write, `finish` or `acked` failed.
///
/// The only `#[non_exhaustive]` error type: it is expected to gain a
/// `Stopped` variant when STOP_SENDING support is added, so a match on it
/// needs a `_` arm.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The stream was reset, with the code that reset it. Stop writing; a reset
    /// with `MESSAGE_OVERFLOW` means the peer mixed messages and one-way streams
    /// (see [the crate docs](crate#before-you-integrate), item 5).
    #[error("the stream was reset: code {0}")]
    Reset(u64),
    /// The connection ended.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLost),
    /// A write was attempted after the stream was finished: a caller bug.
    #[error("write after finish")]
    Finished,
}

/// Why a stream read failed. A clean end of stream is not an error: `read`
/// returns `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// The peer reset the stream, with the code it sent. Data not yet read is
    /// lost.
    #[error("the peer reset the stream: code {0}")]
    Reset(u64),
    /// The connection ended.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLost),
}

/// Why `send_message` failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    /// The message exceeds `MESSAGE_RECV_MAX` (262 144 B). Send it on a stream
    /// instead.
    #[error("the message exceeds MESSAGE_RECV_MAX")]
    TooLarge,
    /// The connection ended.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLost),
}

/// Why `send_datagram` failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DatagramError {
    /// The datagram exceeds `MAX_DATAGRAM_PAYLOAD` (1 169 B). Split it, or send
    /// it on a stream or as a message.
    #[error("the datagram exceeds MAX_DATAGRAM_PAYLOAD")]
    TooLarge,
    /// The connection ended.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLost),
}

/// Why a configuration value was rejected, by
/// [`Connection::set_persistent_keepalive`](crate::shell::Connection::set_persistent_keepalive)
/// or [`Config::with_flow_windows`](crate::config::Config::with_flow_windows).
///
/// A caller mistake, local to this endpoint: nothing reached the wire. Fix
/// the value and call again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The persistent-keepalive interval is below the 1 s floor.
    #[error("the persistent-keepalive interval is below the 1 s floor")]
    KeepaliveTooShort,
    /// The persistent-keepalive interval is at or above the connection's
    /// effective dead timeout.
    #[error("the persistent-keepalive interval is at or above the connection's dead timeout")]
    KeepaliveTooLong,
    /// A flow-control window below its default. The windows can only be raised:
    /// the memory bound, the message size bound, and the initial window a peer
    /// assumes before any credit frame all rest on the defaults.
    #[error("a flow-control window below §10.2's ratified initial value")]
    WindowTooSmall,
    /// A flow-control window above `2^62 - 1`, the largest value a varint
    /// carries.
    ///
    /// MAX_DATA and MAX_STREAM_DATA carry the limit as one varint, and the limit
    /// is an **absolute offset** that only grows, so a window the frame cannot
    /// encode is unusable from the first grant.
    #[error("a flow-control window above VarInt::MAX_VALUE (2^62 - 1)")]
    WindowTooLarge,
    /// The stream window exceeds the connection window. Such a pair would
    /// advertise per-stream credit the connection-level limit refuses anyway.
    #[error("the stream window exceeds the connection window")]
    StreamWindowAboveConnection,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    fn _assert_clone<T: Clone>() {}
    fn _assert_send_sync<T: Send + Sync + 'static>() {}

    /// The exhaustiveness fence for `WriteError`, and the reason it lives
    /// **here** rather than beside the other nine in `tests/spec_errors.rs`.
    ///
    /// `WriteError` is the one type carrying `#[non_exhaustive]` (a
    /// `Stopped` variant is expected with STOP_SENDING support). That
    /// attribute has **no effect within the defining crate** and full
    /// effect outside it, so an integration test in `tests/` (a separate
    /// crate) is *forced* to write a wildcard arm, which then silently
    /// absorbs any variant added later: precisely the event the fence
    /// exists to catch. `tests/spec_errors.rs` covers the other nine, where
    /// an out-of-crate fence does work, and defers this one here.
    ///
    /// **Do not add a `_` arm.** Failing to compile is the whole point:
    /// when `Stopped` lands, this match forces the change to be made on
    /// purpose rather than absorbed by a wildcard.
    #[test]
    fn write_error_is_exhaustive_in_crate() {
        fn fence(e: WriteError) {
            match e {
                WriteError::Reset(code) => {
                    let _: u64 = code;
                }
                WriteError::ConnectionLost(inner) => {
                    let _: ConnectionLost = inner;
                }
                WriteError::Finished => {}
            }
        }
        // Call it, so the fence is live code and not merely a coercion.
        fence(WriteError::Reset(0));
        fence(WriteError::ConnectionLost(ConnectionLost::TimedOut));
        fence(WriteError::Finished);
    }

    /// `ConnectionLost` is fanned out to every holder of a dead
    /// connection, so it must be cloneable. A future payload that is not
    /// would break this silently at the point of use; here it breaks at
    /// compile time.
    #[test]
    fn connection_lost_is_clone() {
        _assert_clone::<ConnectionLost>();
        // Clone propagates to the four types that embed it.
        _assert_clone::<WriteError>();
        _assert_clone::<ReadError>();
        _assert_clone::<MessageError>();
        _assert_clone::<DatagramError>();
        // And the heap-carrying variant clones for real, not just by type.
        let lost = ConnectionLost::PeerClosed {
            code: 0x10,
            reason: b"goodbye".to_vec(),
        };
        assert_eq!(lost.clone(), lost);
    }

    /// Errors are plain data, so they may cross a thread boundary.
    ///
    /// This does **not** violate the no-`Send` rule: that rule is about
    /// the actor path (the `Wire`, the DH provider, the handles), not
    /// about error payloads a consumer will want to put on a channel.
    #[test]
    fn error_types_are_send_and_sync() {
        _assert_send_sync::<ConnectError>();
        _assert_send_sync::<IntroError>();
        _assert_send_sync::<AuthError>();
        _assert_send_sync::<AcceptError>();
        _assert_send_sync::<ConnectionLost>();
        _assert_send_sync::<WriteError>();
        _assert_send_sync::<ReadError>();
        _assert_send_sync::<MessageError>();
        _assert_send_sync::<DatagramError>();
        _assert_send_sync::<ConfigError>();
    }

    /// One instance of every variant, for the display-string check.
    ///
    /// This is a *sample*, not an exhaustiveness fence; that one lives in
    /// `tests/spec_errors.rs`.
    fn every_variant() -> Vec<Box<dyn std::error::Error>> {
        vec![
            Box::new(ConnectError::AlreadyConnected),
            Box::new(ConnectError::TimedOut),
            Box::new(ConnectError::Local),
            Box::new(IntroError::Expired),
            Box::new(IntroError::Evicted),
            Box::new(IntroError::Internal),
            Box::new(IntroError::Malformed),
            Box::new(IntroError::Local),
            Box::new(IntroError::EndpointDropped),
            Box::new(AuthError::Replay),
            Box::new(AuthError::HandshakeFailed),
            Box::new(AuthError::Expired),
            Box::new(AuthError::Local),
            Box::new(AuthError::EndpointDropped),
            Box::new(AcceptError::Stale),
            Box::new(AcceptError::EndpointDropped),
            Box::new(ConnectionLost::TimedOut),
            Box::new(ConnectionLost::NonceExhausted),
            Box::new(ConnectionLost::LocallyClosed),
            Box::new(ConnectionLost::PeerClosed {
                code: 0x10,
                reason: b"bye".to_vec(),
            }),
            Box::new(ConnectionLost::ProtocolViolation { code: 0x01 }),
            Box::new(ConnectionLost::Replaced),
            Box::new(ConnectionLost::EndpointDropped),
            Box::new(WriteError::Reset(7)),
            Box::new(WriteError::ConnectionLost(ConnectionLost::TimedOut)),
            Box::new(WriteError::Finished),
            Box::new(ReadError::Reset(7)),
            Box::new(ReadError::ConnectionLost(ConnectionLost::TimedOut)),
            Box::new(MessageError::TooLarge),
            Box::new(MessageError::ConnectionLost(ConnectionLost::TimedOut)),
            Box::new(DatagramError::TooLarge),
            Box::new(DatagramError::ConnectionLost(ConnectionLost::TimedOut)),
            Box::new(ConfigError::KeepaliveTooShort),
            Box::new(ConfigError::KeepaliveTooLong),
            Box::new(ConfigError::WindowTooSmall),
            Box::new(ConfigError::WindowTooLarge),
            Box::new(ConfigError::StreamWindowAboveConnection),
        ]
    }

    /// Every `Display` string is non-empty, starts lower-case and does not
    /// end in a full stop — the `thiserror` house style, which `-D
    /// warnings` cannot enforce.
    #[test]
    fn display_strings_are_non_empty_and_lowercase_initial() {
        for e in every_variant() {
            let s = e.to_string();
            assert!(!s.is_empty(), "empty display string for {e:?}");
            assert!(
                !s.ends_with('.'),
                "display string ends in a full stop: {s:?}"
            );
            let first = s.chars().next().expect("non-empty");
            assert!(
                !first.is_uppercase(),
                "display string starts upper-case: {s:?}"
            );
        }
    }

    /// `?` lifts a `ConnectionLost` into each of the four types that embed
    /// it, and `#[error(transparent)]` forwards `Display` through
    /// unchanged.
    #[test]
    fn embedded_connection_lost_converts() {
        fn w() -> Result<(), WriteError> {
            Err(ConnectionLost::TimedOut)?
        }
        fn r() -> Result<(), ReadError> {
            Err(ConnectionLost::TimedOut)?
        }
        fn m() -> Result<(), MessageError> {
            Err(ConnectionLost::TimedOut)?
        }
        fn d() -> Result<(), DatagramError> {
            Err(ConnectionLost::TimedOut)?
        }

        assert_eq!(
            w().unwrap_err(),
            WriteError::ConnectionLost(ConnectionLost::TimedOut)
        );
        assert_eq!(
            r().unwrap_err(),
            ReadError::ConnectionLost(ConnectionLost::TimedOut)
        );
        assert_eq!(
            m().unwrap_err(),
            MessageError::ConnectionLost(ConnectionLost::TimedOut)
        );
        assert_eq!(
            d().unwrap_err(),
            DatagramError::ConnectionLost(ConnectionLost::TimedOut)
        );

        // `transparent` means the wrapper adds no message of its own.
        let inner = ConnectionLost::TimedOut.to_string();
        assert_eq!(w().unwrap_err().to_string(), inner);
        assert_eq!(r().unwrap_err().to_string(), inner);
        assert_eq!(m().unwrap_err().to_string(), inner);
        assert_eq!(d().unwrap_err().to_string(), inner);

        // `transparent` also forwards `source()` — so a wrapper reports
        // the *inner* error's source, which for a leaf `ConnectionLost` is
        // `None`. The chain is not lengthened by the wrapper; that is the
        // point of the attribute.
        assert!(ConnectionLost::TimedOut.source().is_none());
        assert!(w().unwrap_err().source().is_none());

        // A non-transparent variant likewise has no source.
        assert!(WriteError::Finished.source().is_none());
    }
}
