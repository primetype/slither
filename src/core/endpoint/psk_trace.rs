//! The responder's log line for a message 1 that failed its tail tag under
//! the PSK this endpoint supplied (ruling 314).
//!
//! Ruling 314 records the maintainer's instruction: when the PSK has rotated
//! on the initiator's side and not yet on the responder's, the connection
//! fails, and the responder logs it, at `tracing` error or warning level,
//! "to keep track of this in the responder's logs". The case, the side and
//! the two allowed levels are his. **Everything else here is PROVISIONAL, a
//! working call no ruling makes**: the level chosen (WARN: the cause is the
//! peer's configuration or bytes, never a local fault, and an outsider can
//! drive it), the target (`slither::policy`), the event name
//! (`psk_tag_failure`), the fields (`route`, `src`, `claimed`), the wording,
//! the four sites that call it, and the absence of any suppression.
//!
//! The four sites are the two routes on which a PSK this endpoint supplied
//! meets a message 1, on each family: `authenticate()` (route `"staged"`,
//! `staged.rs` and `kem_responder.rs`), where the application supplied it,
//! and §6.6's internal route (route `"internal"`, `routing.rs` and
//! `kem_tiebreak.rs`), where the pending dial to the claimed static
//! supplied it (ruling 280). The re-home walks (`staged.rs`'s
//! `try_candidate`, `kem_rehome.rs`) do not call it, and the returned
//! verdict at every site is unchanged: the line is the only difference a
//! caller or a peer can observe.

use std::fmt;
use std::net::SocketAddr;

use crate::identity::{Identity, PskOf};

/// Whether `I`'s suite runs a psk pattern (IKpsk1, pqIKpsk1).
///
/// The pattern is fixed per stamped suite: `kind = no_psk` binds the PSK
/// type to `()` (the `let _: &() = $psk;` in the stamping macros'
/// `complete` arms), and `kind = psk` binds it to hiss's `Psk`, 32 bytes.
/// So the size is non-zero exactly on the psk patterns, and the test folds
/// at compile time.
fn psk_pattern<I: Identity>() -> bool {
    ::core::mem::size_of::<PskOf<I>>() != 0
}

// The gate above rests on hiss's PSK type having a size; a zero-sized
// `Psk` would silence the line on every suite.
const _: () = assert!(::core::mem::size_of::<::hiss::psk::Psk>() != 0);

/// The first eight bytes of a claimed static in lowercase hex, then its
/// length: `"895c795027530a58..(1568 bytes)"`. A prefix and never the whole
/// key: an ML-KEM public key is 1184 or 1568 bytes.
struct ClaimPrefix<'a>(&'a [u8]);

/// Logs, at WARN on `slither::policy`, a message 1 whose tail tag failed
/// under the PSK this endpoint supplied for the static it claims, when
/// `I`'s suite runs a psk pattern and `tag` is set. Does nothing otherwise.
///
/// `tag` is set by the caller only when hiss answered
/// `HandshakeError::DecryptionFailed`, a tag mismatch; our own provider
/// failing a key operation (`HandshakeError::Crypto`) is not a PSK
/// mismatch and does not log. On the no-PSK patterns (IK, pqIK) a tag
/// failure cannot be a PSK, and the call does nothing.
///
/// **What the line is evidence of.** A rotated PSK, a forged message 1 and
/// a corrupted tail are one AEAD outcome: the tag failed, and nothing more
/// is known. **The static in `claimed` is a claim**: a failed tag proves
/// nothing about who sent the message 1, and `src` is the datagram's
/// source address, which the sender chooses. **Anyone who knows this
/// endpoint's public static can cause this line**, by sending message 1s
/// that claim a static this endpoint will supply a PSK for, at the rate the
/// endpoint-wide message-1 token bucket admits (one line per charged
/// message 1 at most; the bucket is shared by every site, not per site).
/// It is a post-mortem record of a refusal, not an alert. No suppression
/// is applied beyond that bucket (PROVISIONAL).
///
/// Never logged: the PSK, anything derived from it, the handshake state,
/// the payload, the timestamp.
///
/// `route` is `"staged"` (`authenticate()`) or `"internal"` (§6.6's
/// internal route).
pub(super) fn trace_psk_tag_failure<I: Identity>(
    tag: bool,
    route: &'static str,
    src: SocketAddr,
    claimed: &[u8],
) {
    if !tag || !psk_pattern::<I>() {
        return;
    }
    tracing::warn!(
        target: "slither::policy",
        event = "psk_tag_failure",
        route,
        %src,
        claimed = %ClaimPrefix(claimed),
        "message 1 failed its tail tag under the PSK this endpoint supplied for the static it \
         claims: the peer may hold a different (rotated) PSK, or the message is forged or \
         corrupted; the static is a claim and proves nothing about the sender"
    );
}

impl fmt::Display for ClaimPrefix<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter().take(8) {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "..({} bytes)", self.0.len())
    }
}
