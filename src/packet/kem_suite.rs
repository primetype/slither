//! Rulings 288 and 289 — the KEM family's suite declaration.
//!
//! The post-quantum suites are `pqIK` and `pqIKpsk1` over ML-KEM-768 or
//! ML-KEM-1024, with the cipher and the hash taken as parameters the way
//! [`channel!`](crate::channel) and [`channel_psk!`](crate::channel_psk)
//! take them (ruling 288 item 9): bubble speaks AES-GCM over SHA-512, and
//! nothing here may hard-code ChaChaPoly or BLAKE2b. Each declaration
//! stamps a hiss state machine and a marker type implementing
//! [`Channel`] and [`KemChannel`], whose sizes are **derived** — from
//! hiss's KEM and cipher constants and ruling 288 item 7's formulas — and
//! asserted at compile time against hiss's own computed message sizes.
//!
//! Each declaration also stamps
//! the suite's impls of the **public** traits a DH suite implements —
//! [`SessionKeys`](crate::packet::SessionKeys),
//! [`Handshake`](crate::packet::Handshake) and
//! [`HandshakeSteps<P>`](crate::packet::HandshakeSteps) for every
//! `P: KemProvider` — through `__kem_handshake_impl!`. The encoding of
//! shape (ii), the names it introduces, and what `Channel::INIT_PACKET_LEN`
//! / `RESP_PACKET_LEN` mean on a KEM suite are not ruled: the stamp defines
//! those two constants as compile-time tripwires.
//!
//! **Public through the two exported macros.**
//! [`kem_channel!`](crate::kem_channel) and
//! [`kem_channel_psk!`](crate::kem_channel_psk) are `#[macro_export]`ed, as
//! `channel!` is, and a consumer crate declares its own suite with them
//! (ruling 306: slither exports no pre-declared suite). Their four helper
//! macros and [`KemChannel`] are `#[doc(hidden)] pub` because the expansion
//! names them in the caller's crate (ruling 307 item 4). Nothing on the DH
//! path calls any of them.
//! Every name here is a working name: the macro spelling and the trait
//! names are plan Q14, which ruling 307 records as open (*The public
//! names*).
//!
//! # The fragment-index bound lives here, once
//!
//! Ruling 289 item 2: *"A fragment whose frag_index is at or above the
//! count is a silent drop at §3.1's gate."* [`init_frag_len`] and
//! [`resp_frag_len`] return `None` for such an index, and that `None` is
//! the whole of the bound: the gate
//! ([`classify_kem`](super::kem_gate::classify_kem)) writes no comparison
//! of its own. A second copy of the bound is a second place for it to be
//! off by one.

use super::fragment;
use crate::constants::kem;
use crate::packet::Channel;

/// A KEM-family suite's extension of [`Channel`]: the parameter set and
/// the sizes ruling 289 adds for fragmentation.
///
/// Not public API: macro plumbing. It is `pub` only because
/// [`kem_channel!`](crate::kem_channel) and
/// [`kem_channel_psk!`](crate::kem_channel_psk) implement it in the
/// caller's crate (ruling 307 item 4).
///
/// The suite's [`Channel`] impl now carries the cipher, the
/// hash, the protocol name and the sizes ruling 288 item 7 derives
/// (`STATIC_PUBLIC_LEN`, `AEAD_TAG_LEN`, `MSG1_LEN`, `MSG2_LEN`), one copy
/// for both families; this trait keeps only what [`Channel`] lacks. Whether
/// these three constants stay crate-private, and what `Channel`'s
/// `INIT_PACKET_LEN` / `RESP_PACKET_LEN` mean on a KEM suite, is OPEN
/// (ruling 307 leaves the encoding of shape (ii) open).
///
/// Implemented only by [`kem_channel!`](crate::kem_channel) and
/// [`kem_channel_psk!`](crate::kem_channel_psk), whose expansion writes every constant as its derivation rather than a
/// literal and then asserts the two message lengths against hiss's
/// `MSG1_SIZE` / `MSG2_SIZE` for the machine it stamped (ruling 288 item
/// 7: *"The KEM stamp must assert its sizes against hiss's
/// MSG1_SIZE/MSG2_SIZE"*).
///
/// **Unattested name** — the rulings name the suites, not a trait.
#[doc(hidden)]
pub trait KemChannel: Channel<Curve = <Self as KemChannel>::Kem> {
    /// The ML-KEM parameter set: `hiss::noise::MlKem768` or
    /// `hiss::noise::MlKem1024`, the same type as [`Channel::Curve`]. Its
    /// `PublicKey` octets are §2.4's canonical static encoding, which mac1
    /// keys on (ruling 289's mac1 paragraph).
    type Kem: hiss::curve::KemCurve<PublicKey: AsRef<[u8]>>;

    /// `CT`: the parameter set's ciphertext length — 1088 on ML-KEM-768,
    /// 1568 on ML-KEM-1024. Ruling 288 item 7.
    const CIPHERTEXT_LEN: usize;

    /// How many `INIT_FRAG`s carry message 1: the fewest that fit.
    /// Ruling 289 item 5.
    const INIT_FRAG_COUNT: usize;

    /// How many `RESP_FRAG`s carry message 2: the fewest that fit.
    /// Ruling 289 item 5.
    const RESP_FRAG_COUNT: usize;
}

/// The exact datagram length of `INIT_FRAG` number `index` for suite `K`,
/// or `None` when `index` is at or above the suite's `INIT_FRAG` count.
/// Ruling 289 items 2 and 4 and its length gate.
///
/// **This is the one place the fragment-index bound is enforced** (see the
/// module documentation). [`fragment::chunk_len`]'s 0 past the count is only a
/// no-panic fallback, never the gate.
///
/// Bounded on [`Channel`] rather than [`KemChannel`] so that the endpoint
/// core, which knows its suite only as a `Channel`, can run the KEM gate.
/// The count is therefore computed here as `frag_count(MSG1_LEN,
/// INIT_FRAG_OVERHEAD)`, the same expression the KEM stamps
/// ([`kem_channel!`](crate::kem_channel),
/// [`kem_channel_psk!`](crate::kem_channel_psk)) write for
/// [`KemChannel::INIT_FRAG_COUNT`], so on a stamped suite the two cannot
/// differ.
pub(crate) fn init_frag_len<K: Channel>(index: usize) -> Option<usize> {
    let count = fragment::frag_count(K::MSG1_LEN, kem::INIT_FRAG_OVERHEAD);
    (index < count)
        .then(|| fragment::chunk_len(K::MSG1_LEN, count, index) + kem::INIT_FRAG_OVERHEAD)
}

/// The exact datagram length of `RESP_FRAG` number `index` for suite `K`,
/// or `None` when `index` is at or above the suite's `RESP_FRAG` count.
/// Ruling 289 items 2 and 4 and its length gate. The same single bound as
/// [`init_frag_len`], and on the same [`Channel`] bound: the count is
/// `frag_count(MSG2_LEN, RESP_FRAG_OVERHEAD)`, the expression the KEM
/// stamps write for [`KemChannel::RESP_FRAG_COUNT`].
pub(crate) fn resp_frag_len<K: Channel>(index: usize) -> Option<usize> {
    let count = fragment::frag_count(K::MSG2_LEN, kem::RESP_FRAG_OVERHEAD);
    (index < count)
        .then(|| fragment::chunk_len(K::MSG2_LEN, count, index) + kem::RESP_FRAG_OVERHEAD)
}

/// Declare a `pqIK` KEM suite over `<ParameterSet, Cipher, Hash>`. Rulings
/// 288 items 5 and 9, 289.
///
/// ```
/// // The expansion names `::hiss`: a consumer crate depends on hiss itself,
/// // on the line slither does, exactly as for `channel!`.
/// mod pq {
///     slither::kem_channel! {
///         /// ML-KEM-1024 with AES-256-GCM and SHA-512.
///         pub Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
///     }
/// }
/// use slither::packet::Channel;
/// assert_eq!(pq::Suite::PROTOCOL_NAME, "Noise_pqIK_MLKEM1024_AESGCM_SHA512");
/// assert_eq!((pq::Suite::MSG1_LEN, pq::Suite::MSG2_LEN), (4748, 3168));
/// ```
///
/// Pick the other parameter set with `hiss::noise::MlKem768`, a PSK with
/// [`kem_channel_psk!`](crate::kem_channel_psk), and any cipher
/// (`AesGcm`, `ChaChaPoly`) and hash (`Sha256`, `Sha384`, `Sha512`,
/// `Blake2s`, `Blake2b`) hiss offers: the declaration fixes none of them
/// (ruling 288 item 9).
///
/// Expands, in the caller's module, to hiss's `PqIK` state machine (wire
/// name `"pqIK"`, carrying §5.2's 12-byte payload on message 1); a unit
/// struct `Name` implementing [`Channel`] (and a hidden plumbing trait),
/// with compile-time assertions tying its sizes to hiss's; and `Name`'s
/// `SessionKeys`, `Handshake` and `HandshakeSteps<P>` impls over that
/// machine, with `Psk = ()`. One invocation per module, since each stamps
/// a type named `PqIK`.
///
/// # `INIT_PACKET_LEN` and `RESP_PACKET_LEN` are compile-time errors here
///
/// What [`Channel::INIT_PACKET_LEN`] and [`Channel::RESP_PACKET_LEN`] mean
/// on a KEM suite is not ruled (a KEM message never fits one datagram), so
/// the stamp defines both as a `const` panic: code that evaluates either
/// for a KEM suite fails to compile. Read `MSG1_LEN` and `MSG2_LEN`.
///
/// # The accept ladder on these suites
///
/// There is no `Proven` rung: the responder checks a **claim**
/// ([`Claimed::check_claim`](crate::shell::Claimed::check_claim)), answers
/// it ([`CheckedClaim::answer`](crate::shell::CheckedClaim::answer)) and
/// gets an [`Answering`](crate::shell::Answering) handle that resolves to
/// the `Connection` when the initiator confirms.
#[macro_export]
macro_rules! kem_channel {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty > ;
    ) => {
        ::hiss::noise! {
            $vis PqIK as "pqIK"<$kem, $cipher, $hash> {
                <- s
                ...
                -> skem, e, s [12]
                <- ekem, skem
            }
        }

        $crate::__kem_channel_impl! {
            $(#[$meta])*
            $vis $name < $kem, $cipher, $hash >;
            machine = PqIK;
        }

        $crate::__kem_handshake_impl! {
            $name < $kem >;
            kind           = no_psk;
            psk_ty         = ();
            machine        = PqIK;
            initiator      = PqIKInitiatorMsg1;
            initiator_sent = PqIKInitiatorMsg2;
            responder      = PqIKResponderMsg1;
            intro          = PqIKResponderMsg1Intro;
            responder_read = PqIKResponderMsg2;
        }
    };
}

/// Declare a `pqIKpsk1` KEM suite over `<ParameterSet, Cipher, Hash>`.
/// Rulings 288 items 5 and 9, 289.
///
/// The same grammar and expansion as [`kem_channel!`](crate::kem_channel),
/// stamping hiss's `PqIKpsk1` machine (wire name `"pqIKpsk1"`), the marker
/// type with its
/// [`Channel`] impl (and the hidden plumbing trait's) and assertions, and its
/// `SessionKeys`, `Handshake` and `HandshakeSteps<P>` impls, with
/// `Psk = hiss::psk::Psk`. The `psk` token puts no bytes on the wire, so the
/// sizes equal `pqIK`'s over the same triple (ruling 288 item 5: *"Within
/// one parameter set the two patterns' wire lengths coincide"*); the
/// protocol names differ.
///
/// ```
/// mod pq {
///     slither::kem_channel_psk! {
///         /// ML-KEM-768 with a PSK, ChaCha20-Poly1305 and BLAKE2b.
///         pub Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
///     }
/// }
/// use slither::packet::Channel;
/// assert_eq!(pq::Suite::PROTOCOL_NAME, "Noise_pqIKpsk1_MLKEM768_ChaChaPoly_BLAKE2b");
/// assert_eq!((pq::Suite::MSG1_LEN, pq::Suite::MSG2_LEN), (3500, 2208));
/// ```
#[macro_export]
macro_rules! kem_channel_psk {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty > ;
    ) => {
        ::hiss::noise! {
            $vis PqIKpsk1 as "pqIKpsk1"<$kem, $cipher, $hash> {
                <- s
                ...
                -> skem, e, s, psk [12]
                <- ekem, skem
            }
        }

        $crate::__kem_channel_impl! {
            $(#[$meta])*
            $vis $name < $kem, $cipher, $hash >;
            machine = PqIKpsk1;
        }

        $crate::__kem_handshake_impl! {
            $name < $kem >;
            kind           = psk;
            psk_ty         = ::hiss::psk::Psk;
            machine        = PqIKpsk1;
            initiator      = PqIKpsk1InitiatorMsg1;
            initiator_sent = PqIKpsk1InitiatorMsg2;
            responder      = PqIKpsk1ResponderMsg1;
            intro          = PqIKpsk1ResponderMsg1Intro;
            responder_read = PqIKpsk1ResponderMsg2;
        }
    };
}

/// The shared body of [`kem_channel!`](crate::kem_channel) and
/// [`kem_channel_psk!`](crate::kem_channel_psk): the marker
/// type, its [`KemChannel`] impl and the compile-time ties. Rulings 288
/// item 7, 289 items 4 and 5.
///
/// Every size is written as its derivation, never a literal — the same
/// discipline as `__channel_impl!` in [`super::suite`] — so a suite whose
/// sizes disagree with the formula cannot be declared, and the assertions
/// at the bottom check the formula against hiss for whichever machine was
/// stamped.
#[doc(hidden)]
#[macro_export]
macro_rules! __kem_channel_impl {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty >;
        machine = $mach:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        $vis struct $name;

        impl $crate::packet::Channel for $name {
            type Family = ::hiss::curve::Kem;
            type Curve = $kem;
            type Cipher = $cipher;
            type Hash = $hash;

            const PROTOCOL_NAME: &'static str = {
                const RAW: ([u8; $crate::packet::suite::PROTOCOL_NAME_CAP], usize) =
                    $crate::packet::suite::protocol_name(
                        <$mach as ::hiss::noise::Pattern>::NAME,
                        <$kem as ::hiss::curve::Curve>::NAME,
                        <$cipher as ::hiss::noise::Cipher>::NAME,
                        <$hash as ::hiss::noise::Hash>::NAME,
                    );
                const BYTES: &[u8] = &RAW.0;

                match ::core::str::from_utf8(BYTES.split_at(RAW.1).0) {
                    ::core::result::Result::Ok(name) => name,
                    ::core::result::Result::Err(_) => {
                        ::core::panic!("the suite's Noise protocol name is not UTF-8")
                    }
                }
            };

            const STATIC_PUBLIC_LEN: usize = <$kem as ::hiss::curve::Curve>::PUBLIC_KEY_SIZE;
            const AEAD_TAG_LEN: usize = <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;

            // Ruling 288 item 7, executed. Message 1 is `skem, e, s` plus
            // the payload: the encapsulation to the responder's static, the
            // ephemeral in clear, the sealed static, the sealed payload.
            // Message 2 is `ekem, skem`: two ciphertexts, the second sealed,
            // and the empty payload's tag.
            const MSG1_LEN: usize = <Self as $crate::packet::KemChannel>::CIPHERTEXT_LEN
                + Self::STATIC_PUBLIC_LEN
                + (Self::STATIC_PUBLIC_LEN + Self::AEAD_TAG_LEN)
                + ($crate::constants::MSG1_PAYLOAD_LEN + Self::AEAD_TAG_LEN);
            const MSG2_LEN: usize = <Self as $crate::packet::KemChannel>::CIPHERTEXT_LEN
                + (<Self as $crate::packet::KemChannel>::CIPHERTEXT_LEN
                    + Self::AEAD_TAG_LEN)
                + Self::AEAD_TAG_LEN;

            // TRIPWIRE, not a value. What `INIT_PACKET_LEN` /
            // `RESP_PACKET_LEN` mean on a KEM suite is OPEN (ruling 307
            // leaves the encoding of shape (ii) open; a KEM message never
            // fits one datagram, ruling 288). Evaluating either for a KEM
            // suite is a compile error (E0080). rustc reports each constant
            // once, naming only the first instantiated reader, so the list
            // of readers is found by iterating, not from one build. The
            // endpoint core reads the two optional one-datagram lengths
            // below instead, which is how a KEM endpoint compiles without a
            // value being chosen here.
            const INIT_PACKET_LEN: usize = ::core::panic!(
                "OPEN (ruling 307): Channel::INIT_PACKET_LEN has no meaning ruled for a KEM suite"
            );
            const RESP_PACKET_LEN: usize = ::core::panic!(
                "OPEN (ruling 307): Channel::RESP_PACKET_LEN has no meaning ruled for a KEM suite"
            );
            // KEM arm, built by slice S4 (initiation fragments) and
            // S6 (response fragments). A KEM suite has no classical
            // single-datagram Init or Resp packet; `None` makes §3.1's gate
            // drop a 0x01 / 0x02 on a KEM endpoint.
            const INIT_DATAGRAM_LEN: ::core::option::Option<usize> = ::core::option::Option::None;
            const RESP_DATAGRAM_LEN: ::core::option::Option<usize> = ::core::option::Option::None;
        }

        impl $crate::packet::KemChannel for $name {
            type Kem = $kem;

            const CIPHERTEXT_LEN: usize = <$kem as ::hiss::curve::KemCurve>::CIPHERTEXT_SIZE;

            const INIT_FRAG_COUNT: usize = $crate::packet::frag_count(
                <Self as $crate::packet::Channel>::MSG1_LEN,
                $crate::constants::INIT_FRAG_OVERHEAD,
            );
            const RESP_FRAG_COUNT: usize = $crate::packet::frag_count(
                <Self as $crate::packet::Channel>::MSG2_LEN,
                $crate::constants::RESP_FRAG_OVERHEAD,
            );
        }

        // Ruling 288 item 7 against hiss's own computed sizes. This is also
        // what ties the `[12]` literal in the token block to
        // `constants::MSG1_PAYLOAD_LEN`, and what pins "the `psk` token puts
        // no bytes on the wire" on a `kem_channel_psk!` suite.
        const _: () = assert!(
            <$name as $crate::packet::Channel>::MSG1_LEN == $mach::MSG1_SIZE,
            "ruling 288's KEM MSG1_LEN disagrees with hiss's computed MSG1_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::packet::Channel>::MSG2_LEN == $mach::MSG2_SIZE,
            "ruling 288's KEM MSG2_LEN disagrees with hiss's computed MSG2_SIZE"
        );
        // Ruling 301: the KEM analogue of `constants.rs`'s classical
        // `AMPLIFICATION_FACTOR × INIT_PACKET_LEN >= RESP_PACKET_LEN`, over
        // wire lengths and asserted for each parameter set. The arming at
        // confirmation credits message 1's canonical fragments and the
        // smallest confirming datagram (an empty-plaintext keepalive) and
        // charges message 2's fragments; what is left must admit one full
        // datagram, which covers the ACK and the path challenge after
        // message 2.
        const _: () = assert!(
            $crate::constants::AMPLIFICATION_FACTOR as usize
                * (<$name as $crate::packet::Channel>::MSG1_LEN
                    + <$name as $crate::packet::KemChannel>::INIT_FRAG_COUNT
                        * $crate::constants::INIT_FRAG_OVERHEAD
                    + $crate::constants::DATA_HEADER_LEN
                    + $crate::constants::AEAD_TAG_LEN)
                >= <$name as $crate::packet::Channel>::MSG2_LEN
                    + <$name as $crate::packet::KemChannel>::RESP_FRAG_COUNT
                        * $crate::constants::RESP_FRAG_OVERHEAD
                    + $crate::constants::MAX_DATAGRAM,
            "ruling 301: the KEM arming admits the ACK and the challenge after message 2"
        );
        // Ruling 288 item 7: "TAG stays 16 on every suite of both families".
        const _: () = assert!(
            <$name as $crate::packet::Channel>::AEAD_TAG_LEN
                == $crate::constants::AEAD_TAG_LEN
        );

        // Ruling 289 item 5: every fragment fits one datagram. Chunk 0 is
        // the longest under item 4's near-equal split, so it bounds them
        // all.
        const _: () = assert!(
            $crate::packet::chunk_len(
                <$name as $crate::packet::Channel>::MSG1_LEN,
                <$name as $crate::packet::KemChannel>::INIT_FRAG_COUNT,
                0,
            ) + $crate::constants::INIT_FRAG_OVERHEAD
                <= $crate::constants::MAX_DATAGRAM
        );
        const _: () = assert!(
            $crate::packet::chunk_len(
                <$name as $crate::packet::Channel>::MSG2_LEN,
                <$name as $crate::packet::KemChannel>::RESP_FRAG_COUNT,
                0,
            ) + $crate::constants::RESP_FRAG_OVERHEAD
                <= $crate::constants::MAX_DATAGRAM
        );

        // A KEM message never fits one datagram — ruling 288's reason for
        // not reusing 0x01 / 0x02 for the KEM family.
        const _: () =
            assert!(<$name as $crate::packet::KemChannel>::INIT_FRAG_COUNT >= 2);
        const _: () =
            assert!(<$name as $crate::packet::KemChannel>::RESP_FRAG_COUNT >= 2);

        // Ruling 289 item 6: frag_index is one byte.
        const _: () = assert!(
            <$name as $crate::packet::KemChannel>::INIT_FRAG_COUNT
                <= u8::MAX as usize + 1
        );
        const _: () = assert!(
            <$name as $crate::packet::KemChannel>::RESP_FRAG_COUNT
                <= u8::MAX as usize + 1
        );

        // The responder's message-1 reassembly table keeps one bit per
        // `INIT_FRAG` in a `u8` bitmap: a suite with more fragments could
        // never complete a message 1 there.
        const _: () = assert!(
            <$name as $crate::packet::KemChannel>::INIT_FRAG_COUNT
                <= u8::BITS as usize,
            "the reassembly table's bitmap holds at most 8 INIT_FRAGs"
        );
        // The initiator's message-2 table (slice S6) keeps one bit per
        // `RESP_FRAG` in a `u8` bitmap likewise.
        const _: () = assert!(
            <$name as $crate::packet::KemChannel>::RESP_FRAG_COUNT
                <= u8::BITS as usize,
            "the message-2 reassembly table's bitmap holds at most 8 RESP_FRAGs"
        );
    };
}

/// The `Handshake` and `HandshakeSteps<P>` impls (and the `SessionKeys`
/// impl) that both KEM declarations stamp, beside the marker that
/// `__kem_channel_impl!` declares. Rulings 291 and 292.
///
/// Each verb is the one hiss call the traits document. The two message reads
/// convert the slice to hiss's fixed-size array first and answer a wrong
/// length with `HandshakeError::MessageTooShort` without calling hiss, as
/// the classical stamp does. The responder's split is
/// `into_unverified()` then `into_datagram_with_epoch`, written as one
/// expression so the unverified transport is never bound to a name.
///
/// The five state names are passed in because `macro_rules` cannot
/// concatenate identifiers, the same reason `__channel_impl!` takes them;
/// `kind` picks the PSK arm of the two helpers below.
#[doc(hidden)]
#[macro_export]
macro_rules! __kem_handshake_impl {
    (
        $name:ident < $kem:ty >;
        kind           = $kind:ident;
        psk_ty         = $psk_ty:ty;
        machine        = $mach:ident;
        initiator      = $init:ident;
        initiator_sent = $init_sent:ident;
        responder      = $resp:ident;
        intro          = $intro:ident;
        responder_read = $resp_read:ident;
    ) => {
        impl $crate::packet::Handshake for $name {
            type Initiator<P: ::hiss::provider::CryptoKeyProvider<$kem>> = $init<P>;
            type InitiatorSent<P: ::hiss::provider::CryptoKeyProvider<$kem>> = $init_sent<P>;
            type Responder<P: ::hiss::provider::CryptoKeyProvider<$kem>> = $resp<P>;
            type Msg1Intro<P: ::hiss::provider::CryptoKeyProvider<$kem>> = $intro<P>;
            type ResponderRead<P: ::hiss::provider::CryptoKeyProvider<$kem>> = $resp_read<P>;

            type Psk = $psk_ty;

            // The initiator's transport only: its responder is proven when
            // message 2 opens. The responder ends in `Pending`.
            type Transport = ::hiss::noise::Transport<$mach>;

            // The KEM family's outputs. The responder's claims
            // stay hiss `Claimed` values and its end stays hiss's
            // `PendingTransport` (rulings 291 and 292).
            type Pending = ::hiss::noise::PendingTransport<$mach>;
            type ClaimedStatic = ::hiss::noise::Claimed<<$kem as ::hiss::curve::Curve>::PublicKey>;
            type ClaimedPayload = ::hiss::noise::Claimed<[u8; $crate::constants::MSG1_PAYLOAD_LEN]>;
            type ResponderEnd = ::hiss::noise::PendingTransport<$mach>;

            fn static_view(
                claimed: &::hiss::noise::Claimed<<$kem as ::hiss::curve::Curve>::PublicKey>,
            ) -> &<$kem as ::hiss::curve::Curve>::PublicKey {
                claimed.unverified()
            }

            fn static_by_family(
                claimed: ::hiss::noise::Claimed<<$kem as ::hiss::curve::Curve>::PublicKey>,
            ) -> $crate::packet::ClaimedStaticByFamily<Self> {
                $crate::packet::ByFamily::Kem(claimed, ())
            }

            fn payload_by_family(
                payload: ::hiss::noise::Claimed<[u8; $crate::constants::MSG1_PAYLOAD_LEN]>,
            ) -> $crate::packet::ClaimedPayloadByFamily<Self> {
                $crate::packet::ByFamily::Kem(payload, ())
            }

            fn end_by_family(
                end: ::hiss::noise::PendingTransport<$mach>,
            ) -> $crate::packet::ResponderEndByFamily<Self> {
                $crate::packet::ByFamily::Kem(end, ())
            }

            fn into_datagram(
                transport: ::hiss::noise::Transport<$mach>,
                epoch_size: ::core::num::NonZeroU64,
            ) -> (
                ::hiss::noise::DatagramSend<$mach>,
                ::hiss::noise::DatagramRecv<$mach>,
            ) {
                transport.into_datagram_with_epoch(epoch_size)
            }

            fn into_unverified_halves(
                pending: ::hiss::noise::PendingTransport<$mach>,
                epoch_size: ::core::num::NonZeroU64,
            ) -> (
                ::hiss::noise::DatagramSend<$mach>,
                ::hiss::noise::DatagramRecv<$mach>,
            ) {
                pending
                    .into_unverified()
                    .into_datagram_with_epoch(epoch_size)
            }
        }

        // The provider-consuming half, for every KEM provider: the
        // `KemProvider` bound is in scope here, so hiss's inherent
        // transitions are callable.
        impl<P: ::hiss::provider::KemProvider<$kem>> $crate::packet::HandshakeSteps<P> for $name {
            fn initiator(
                provider: P,
                prologue: &[u8],
                remote_static: <$kem as ::hiss::curve::Curve>::PublicKey,
            ) -> $init<P> {
                $mach::initiator(provider, prologue, remote_static)
            }

            fn write_msg1(
                state: $init<P>,
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
                psk: &Self::Psk,
                payload: &[u8; $crate::constants::MSG1_PAYLOAD_LEN],
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $init_sent<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) =
                    $crate::__kem_write_msg1!($kind, state, static_key, psk, payload)?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg2(
                state: $init_sent<P>,
                msg2: &[u8],
            ) -> ::core::result::Result<
                ::hiss::noise::Transport<$mach>,
                ::hiss::noise::HandshakeError,
            > {
                let exact: &[u8; $mach::MSG2_SIZE] = match ::core::convert::TryFrom::try_from(msg2)
                {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                state.read_message_2(exact)
            }

            fn responder(
                provider: P,
                prologue: &[u8],
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
            ) -> ::core::result::Result<$resp<P>, ::hiss::noise::HandshakeError> {
                $mach::responder(provider, prologue, static_key)
            }

            fn read_msg1_intro(
                state: $resp<P>,
                msg1: &[u8],
            ) -> ::core::result::Result<
                (
                    ::hiss::noise::Claimed<<$kem as ::hiss::curve::Curve>::PublicKey>,
                    $intro<P>,
                ),
                ::hiss::noise::HandshakeError,
            > {
                let exact: &[u8; $mach::MSG1_SIZE] = match ::core::convert::TryFrom::try_from(msg1)
                {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                state.read_message_1_intro(exact)
            }

            fn complete(
                mid: $intro<P>,
                psk: &Self::Psk,
            ) -> ::core::result::Result<
                (
                    ::hiss::noise::Claimed<[u8; $crate::constants::MSG1_PAYLOAD_LEN]>,
                    $resp_read<P>,
                ),
                ::hiss::noise::HandshakeError,
            > {
                $crate::__kem_complete!($kind, mid, psk)
            }

            fn write_msg2(
                state: $resp_read<P>,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, ::hiss::noise::PendingTransport<$mach>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, pending) = state.write_message_2()?;
                ::core::result::Result::Ok((bytes.to_vec(), pending))
            }
        }

        // The KEM suite's session half -- the same trait a DH suite
        // implements, with the parameter set's encapsulation key as the
        // peer key. Seal/Open are the datagram halves both splits return
        // (`into_unverified_halves` for the responder's pending end,
        // `into_datagram` for the initiator's `Transport`).
        impl $crate::packet::handshake::SessionKeys for $name {
            type RemoteStatic = <$kem as ::hiss::curve::Curve>::PublicKey;
            type Seal = ::hiss::noise::DatagramSend<$mach>;
            type Open = ::hiss::noise::DatagramRecv<$mach>;

            fn next_counter(seal: &::hiss::noise::DatagramSend<$mach>) -> u64 {
                seal.next_counter()
            }

            fn session_id(seal: &::hiss::noise::DatagramSend<$mach>) -> &::hiss::noise::SessionId {
                seal.session_id()
            }

            fn seal(
                seal: &mut ::hiss::noise::DatagramSend<$mach>,
                ad: &[u8],
                plaintext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<(u64, usize), ::hiss::noise::HandshakeError> {
                seal.encrypt_next(ad, plaintext, out)
            }

            fn open(
                open: &mut ::hiss::noise::DatagramRecv<$mach>,
                counter: u64,
                ad: &[u8],
                ciphertext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<usize, ::hiss::noise::HandshakeError> {
                open.decrypt_at(counter, ad, ciphertext, out)
            }
        }
    };
}

/// `write_message_1`'s argument list per pattern: pqIKpsk1's takes the PSK
/// before the payload, pqIK's takes none. On `no_psk` the `&()` binding
/// makes the arm compile only where `Psk = ()`, so a pqIK stamp cannot be
/// handed a PSK it would silently ignore.
#[doc(hidden)]
#[macro_export]
macro_rules! __kem_write_msg1 {
    (no_psk, $state:expr, $key:expr, $psk:expr, $payload:expr) => {{
        let _: &() = $psk;
        $state.write_message_1($key, $payload)
    }};
    (psk, $state:expr, $key:expr, $psk:expr, $payload:expr) => {
        $state.write_message_1($key, $psk, $payload)
    };
}

/// `complete`'s argument list per pattern: pqIKpsk1's takes the PSK (its
/// `psk` token follows the `s`, so hiss asks for it here), pqIK's takes
/// none. The `&()` binding does what it does in `__kem_write_msg1!`.
#[doc(hidden)]
#[macro_export]
macro_rules! __kem_complete {
    (no_psk, $mid:expr, $psk:expr) => {{
        let _: &() = $psk;
        $mid.complete()
    }};
    (psk, $mid:expr, $psk:expr) => {
        $mid.complete($psk)
    };
}

// The crate's own tests reach the stamps by the path they always used
// (`crate::packet::kem_suite::kem_channel!`); the exported macros live at
// the crate root. Test-only: nothing else in the library names this path.
#[cfg(test)]
pub(crate) use crate::{kem_channel, kem_channel_psk};
