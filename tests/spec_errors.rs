//! Exhaustiveness fence over the public error taxonomy.
//!
//! The taxonomy is closed: every variant of every error type appears
//! exactly once. For each of the ten error types this file defines a
//! function that takes a value of that type and `match`es it with **no
//! wildcard arm**. That absence is the whole point: a `_` arm would silently
//! keep compiling the day a variant is added or removed, defeating the
//! fence. If a variant list here ever stops matching the crate's, this file
//! stops *compiling*. Do not "fix" that by adding a `_` arm: it means the
//! error taxonomy changed, and that is a deliberate decision, not a test
//! edit.
//!
//! Each fence function is referenced (as a bare function pointer) from a
//! `#[test]`, rather than called on a constructed instance: several
//! variants carry fields (e.g. `ConnectionLost::PeerClosed`'s `reason`)
//! whose exact Rust type is not fixed by the taxonomy, and guessing one to
//! build a dummy value would risk a false-negative compile failure
//! unrelated to the taxonomy itself. Taking the function pointer is enough
//! to force the match to be type-checked (and to keep it from being
//! flagged dead code under `-D warnings`) without that risk. Where the
//! taxonomy *does* give an explicit field type (`WriteError::Reset(u64)`,
//! `ReadError::Reset(u64)`), the match arm below annotates the binding
//! with that type, so a field-type drift also fails to compile.
//!
//! `ConfigError` is the one exception: it is a **configuration** error for
//! `set_persistent_keepalive` and `Config::with_flow_windows`, and is kept
//! outside the protocol-error taxonomy, because no peer, packet, or
//! connection state is involved.

use slither::error::*;

fn requires_clone<T: Clone>() {}

#[test]
fn connection_lost_is_clone() {
    // `closed()` is a *latched* signal, awaitable concurrently from any
    // number of tasks, and resolves with the `ConnectionLost` that ended
    // the connection every time it is polled after death. That needs
    // `ConnectionLost` to be `Clone`, which is a derive, not a variant
    // change: the taxonomy stays closed.
    requires_clone::<ConnectionLost>();
}

#[test]
fn connect_error_is_exhaustively_matched() {
    let _: fn(ConnectError) = match_connect_error;
}

#[test]
fn intro_error_is_exhaustively_matched() {
    let _: fn(IntroError) = match_intro_error;
}

#[test]
fn auth_error_is_exhaustively_matched() {
    let _: fn(AuthError) = match_auth_error;
}

#[test]
fn accept_error_is_exhaustively_matched() {
    let _: fn(AcceptError) = match_accept_error;
}

#[test]
fn connection_lost_is_exhaustively_matched() {
    let _: fn(ConnectionLost) = match_connection_lost;
}

/// NOT an exhaustiveness fence, despite the shape of its neighbours.
/// `WriteError` is `#[non_exhaustive]`, so out of crate this cannot be
/// one — see the comment on `match_write_error`'s wildcard arm. The real
/// fence is `src/error.rs::tests::write_error_is_exhaustive_in_crate`.
/// Kept only to check the three known variants' payload shapes.
#[test]
fn write_error_known_variants_have_the_documented_shapes() {
    match_write_error(WriteError::Reset(0));
    match_write_error(WriteError::ConnectionLost(ConnectionLost::TimedOut));
    match_write_error(WriteError::Finished);
}

#[test]
fn read_error_is_exhaustively_matched() {
    let _: fn(ReadError) = match_read_error;
}

#[test]
fn message_error_is_exhaustively_matched() {
    let _: fn(MessageError) = match_message_error;
}

#[test]
fn datagram_error_is_exhaustively_matched() {
    let _: fn(DatagramError) = match_datagram_error;
}

#[test]
fn config_error_is_exhaustively_matched() {
    let _: fn(ConfigError) = match_config_error;
}

// =======================================================================
// The fence functions themselves.
// =======================================================================

/// `ConnectError::{AlreadyConnected, TimedOut, Local}`: exactly three
/// variants, all unit. `AlreadyConnected` is returned by `connect()` itself
/// and also as the resolution of an in-flight `Connecting` that loses the
/// simultaneous-dial tie-break; `TimedOut` is the initial-connect give-up at
/// `HANDSHAKE_GIVEUP`; `Local` is *our own* `Identity::open()` failing, for
/// example a locked enclave or a hardware fault.
fn match_connect_error(e: ConnectError) {
    match e {
        ConnectError::AlreadyConnected => {}
        ConnectError::TimedOut => {}
        ConnectError::Local => {}
    }
}

/// `IntroError::{Expired, Evicted, Internal, Malformed, Local,
/// EndpointDropped}`: exactly **six** variants, all unit. There is no
/// `Superseded` variant, and none should be added. `Local` is *our own*
/// provider failing, and is the opposite of `Malformed` in every way that
/// matters: the chain is left **parked** and a retry can still succeed,
/// where a `Malformed` chain is discarded and the verdict is definitive.
///
/// `Evicted` reports a parked chain displaced by one of the two cap rules
/// before its TTL. It is distinct from `Expired`, which would falsely name
/// the 15 s timeout for what was a microsecond-scale loss of a race for a
/// slot.
fn match_intro_error(e: IntroError) {
    match e {
        IntroError::Expired => {}
        IntroError::Evicted => {}
        IntroError::Internal => {}
        IntroError::Malformed => {}
        IntroError::Local => {}
        IntroError::EndpointDropped => {}
    }
}

/// `AuthError::{Replay, HandshakeFailed, Expired, Local, EndpointDropped}`:
/// exactly five variants, all unit. `HandshakeFailed` is the only variant in
/// the staged taxonomy that is a security signal; `Local` exists so that
/// *our own* provider failing does not fall through to it and report the
/// peer as an attacker.
fn match_auth_error(e: AuthError) {
    match e {
        AuthError::Replay => {}
        AuthError::HandshakeFailed => {}
        AuthError::Expired => {}
        AuthError::Local => {}
        AuthError::EndpointDropped => {}
    }
}

/// `AcceptError::{Stale, EndpointDropped}`: exactly two variants, both
/// unit. Explicitly **not** four: there is no `Expired` and no
/// `AlreadyConnected` here.
fn match_accept_error(e: AcceptError) {
    match e {
        AcceptError::Stale => {}
        AcceptError::EndpointDropped => {}
    }
}

/// `ConnectionLost::{TimedOut, NonceExhausted, LocallyClosed,
/// PeerClosed { code, reason }, ProtocolViolation { code }, Replaced,
/// EndpointDropped}`: exactly seven variants. `PeerClosed` and
/// `ProtocolViolation` are the two struct-shaped ones (the shape itself,
/// field names and arity, is what this match's patterns assert); the other
/// five are unit.
fn match_connection_lost(e: ConnectionLost) {
    match e {
        ConnectionLost::TimedOut => {}
        ConnectionLost::NonceExhausted => {}
        ConnectionLost::LocallyClosed => {}
        ConnectionLost::PeerClosed { code, reason } => {
            // Shape only (the field types are not pinned beyond "carries
            // the peer's CLOSE payload"): both fields must exist, named
            // exactly `code` and `reason`.
            let _ = code;
            let _ = reason;
        }
        ConnectionLost::ProtocolViolation { code } => {
            let _ = code;
        }
        ConnectionLost::Replaced => {}
        ConnectionLost::EndpointDropped => {}
    }
}

/// `WriteError::{Reset(u64), ConnectionLost(ConnectionLost), Finished}`:
/// exactly three *documented* variants, but this is the ONE type in the
/// taxonomy marked `#[non_exhaustive]`, because a `Stopped` variant is
/// reserved for a later addition and this type will demonstrably gain a
/// variant. `#[non_exhaustive]` has no effect within the defining crate,
/// but this file is compiled as a separate crate (anything under `tests/`
/// is), and from outside the defining crate the compiler *requires* a
/// wildcard arm on a non_exhaustive enum's match; there is no way to
/// satisfy rustc here without one, unlike every other function in this
/// file. The `_` below is therefore load-bearing, not a shortcut: it stays
/// loud by panicking rather than silently doing nothing, so an actually-new
/// variant is still caught (at test-run time, since a compile-time catch is
/// exactly what `#[non_exhaustive]` forecloses here).
fn match_write_error(e: WriteError) {
    match e {
        WriteError::Reset(code) => {
            let _: u64 = code;
        }
        WriteError::ConnectionLost(inner) => {
            let _: ConnectionLost = inner;
        }
        WriteError::Finished => {}
        // NOT a fence. `WriteError` is `#[non_exhaustive]`, and this file is
        // a separate crate, so the compiler REQUIRES this arm, which means
        // it silently absorbs any variant added later. Mutation testing
        // showed it: an extra variant passed `cargo build`, `cargo test`,
        // and this very test.
        //
        // The real fence for `WriteError` is IN-CRATE, at
        // `src/error.rs::tests::write_error_is_exhaustive_in_crate`, where
        // `#[non_exhaustive]` has no effect and the match is genuinely
        // exhaustive. Do not try to restore a fence here; it cannot work.
        _ => unreachable!("see src/error.rs for this type's real fence"),
    }
}

/// `ReadError::{Reset(u64), ConnectionLost(ConnectionLost)}`: exactly two
/// variants. `Reset(code)` is the peer's RESET_STREAM.
fn match_read_error(e: ReadError) {
    match e {
        ReadError::Reset(code) => {
            let _: u64 = code;
        }
        ReadError::ConnectionLost(inner) => {
            let _: ConnectionLost = inner;
        }
    }
}

/// `MessageError::{TooLarge, ConnectionLost(ConnectionLost)}`: exactly two
/// variants. `TooLarge`: payload > `MESSAGE_RECV_MAX` at the handle.
fn match_message_error(e: MessageError) {
    match e {
        MessageError::TooLarge => {}
        MessageError::ConnectionLost(inner) => {
            let _: ConnectionLost = inner;
        }
    }
}

/// `DatagramError::{TooLarge, ConnectionLost(ConnectionLost)}`: exactly two
/// variants. `TooLarge`: payload > `MAX_DATAGRAM_PAYLOAD` at the handle.
fn match_datagram_error(e: DatagramError) {
    match e {
        DatagramError::TooLarge => {}
        DatagramError::ConnectionLost(inner) => {
            let _: ConnectionLost = inner;
        }
    }
}

/// `ConfigError` is deliberately **outside** the closed protocol-error
/// taxonomy: it is a **configuration** error, no peer, no packet and no
/// connection state is involved, and nothing about it is observable on the
/// wire. `set_persistent_keepalive` returns `Result<(), ConfigError>`:
/// `KeepaliveTooShort` (below 1 s, the floor) and `KeepaliveTooLong` (at or
/// above `DEAD_TIMEOUT`, the ceiling). `Config::with_flow_windows` returns
/// `Result<Config, ConfigError>` with three window refusals:
/// `WindowTooSmall` (below the protocol's initial window), `WindowTooLarge`
/// (above `2^62 - 1`), `StreamWindowAboveConnection` (the pair inverted).
/// Each variant names the bound it violated.
fn match_config_error(e: ConfigError) {
    match e {
        ConfigError::KeepaliveTooShort => {}
        ConfigError::KeepaliveTooLong => {}
        ConfigError::WindowTooSmall => {}
        ConfigError::WindowTooLarge => {}
        ConfigError::StreamWindowAboveConnection => {}
    }
}
