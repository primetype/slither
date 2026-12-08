//! Rulings 288 and 289 — the KEM family's suite declaration.
//!
//! The post-quantum suites are `pqIK` and `pqIKpsk1` over ML-KEM-768 or
//! ML-KEM-1024, with the cipher and the hash taken as parameters the way
//! [`channel!`](crate::channel) and [`channel_psk!`](crate::channel_psk)
//! take them (ruling 288 item 9): bubble speaks AES-GCM over SHA-512, and
//! nothing here may hard-code ChaChaPoly or BLAKE2b. Each declaration
//! stamps a hiss state machine and a marker type implementing
//! [`KemChannel`], whose sizes are **derived** — from hiss's KEM and cipher
//! constants and ruling 288 item 7's formulas — and asserted at compile time
//! against hiss's own computed message sizes.
//!
//! **Crate-private.** Nothing in this module is reachable from slither's
//! public API, and nothing on the DH path calls it. [`KemChannel`] is named
//! by the KEM fragment codec, the KEM gate, the KEM handshake seam and the
//! KEM identity; the two length functions by the codec and the gate; and
//! the macros are invoked only by tests until an endpoint declares a KEM
//! suite. Each declaration also stamps its suite's
//! [`KemHandshake`](super::kem_handshake::KemHandshake) impl through
//! `__kem_handshake_impl!`: that trait is the handshake seam, which ruling
//! 288 item 8 puts out of its own scope and leaves to ruling 291 and the
//! build order; it lives in its own module. Its public shape is ruling 291
//! open point 2, which is not yet ruled.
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

// The macros are invoked only from test code until the endpoint slice
// declares a KEM suite, so the non-test library build would otherwise warn
// on an unused macro, its unused re-export and the functions below.
#![cfg_attr(not(test), allow(dead_code, unused_macros, unused_imports))]

use super::fragment;
use crate::constants::kem;

/// A KEM-family suite: one `<ParameterSet, Cipher, Hash>` triple plus the
/// sizes ruling 288 item 7 and ruling 289 derive from it. Crate-private.
///
/// Implemented only by [`kem_channel!`] and [`kem_channel_psk!`], whose
/// expansion writes every constant below as its derivation rather than a
/// literal and then asserts the two message lengths against hiss's
/// `MSG1_SIZE` / `MSG2_SIZE` for the machine it stamped (ruling 288 item
/// 7: *"The KEM stamp must assert its sizes against hiss's
/// MSG1_SIZE/MSG2_SIZE"*).
///
/// **Unattested name** — the rulings name the suites, not a trait.
pub(crate) trait KemChannel {
    /// The ML-KEM parameter set: `hiss::noise::MlKem768` or
    /// `hiss::noise::MlKem1024`. Its `PublicKey` octets are §2.4's
    /// canonical static encoding, which mac1 keys on (ruling 289's mac1
    /// paragraph).
    type Kem: hiss::curve::KemCurve<PublicKey: AsRef<[u8]>>;

    /// The AEAD cipher. A parameter, not a choice (ruling 288 item 9).
    type Cipher: hiss::noise::Cipher;

    /// The Noise hash. A parameter (ruling 288 item 9). **mac1 does not
    /// follow it**: mac1 is keyed BLAKE2b for every suite of both families.
    type Hash: hiss::noise::Hash;

    /// `Noise_pqIK_<set>_<cipher>_<hash>` or
    /// `Noise_pqIKpsk1_<set>_<cipher>_<hash>`. Ruling 288 item 5.
    const PROTOCOL_NAME: &'static str;

    /// `PK`: the parameter set's public-key (encapsulation-key) encoding
    /// length — 1184 on ML-KEM-768, 1568 on ML-KEM-1024. Ruling 288 item 7.
    const STATIC_PUBLIC_LEN: usize;

    /// `CT`: the parameter set's ciphertext length — 1088 on ML-KEM-768,
    /// 1568 on ML-KEM-1024. Ruling 288 item 7.
    const CIPHERTEXT_LEN: usize;

    /// `TAG`: the cipher's tag length, 16 on every suite of both families.
    /// Ruling 288 item 7.
    const AEAD_TAG_LEN: usize;

    /// `CT + PK + (PK + TAG) + (MSG1_PAYLOAD_LEN + TAG)`. Ruling 288 item 7.
    const MSG1_LEN: usize;

    /// `CT + (CT + TAG) + TAG`. Ruling 288 item 7.
    const MSG2_LEN: usize;

    /// How many `INIT_FRAG`s carry message 1: the fewest that fit.
    /// Ruling 289 item 5.
    const INIT_FRAG_COUNT: usize;

    /// How many `RESP_FRAG`s carry message 2: the fewest that fit.
    /// Ruling 289 item 5.
    const RESP_FRAG_COUNT: usize;
}

/// The exact datagram length of `INIT_FRAG` number `index` for suite `K`,
/// or `None` when `index >= K::INIT_FRAG_COUNT`. Ruling 289 items 2 and 4
/// and its length gate.
///
/// **This is the one place the fragment-index bound is enforced** (see the
/// module documentation). [`fragment::chunk_len`]'s 0 past the count is only a
/// no-panic fallback, never the gate.
pub(crate) fn init_frag_len<K: KemChannel>(index: usize) -> Option<usize> {
    (index < K::INIT_FRAG_COUNT).then(|| {
        fragment::chunk_len(K::MSG1_LEN, K::INIT_FRAG_COUNT, index) + kem::INIT_FRAG_OVERHEAD
    })
}

/// The exact datagram length of `RESP_FRAG` number `index` for suite `K`,
/// or `None` when `index >= K::RESP_FRAG_COUNT`. Ruling 289 items 2 and 4
/// and its length gate. The same single bound as [`init_frag_len`].
pub(crate) fn resp_frag_len<K: KemChannel>(index: usize) -> Option<usize> {
    (index < K::RESP_FRAG_COUNT).then(|| {
        fragment::chunk_len(K::MSG2_LEN, K::RESP_FRAG_COUNT, index) + kem::RESP_FRAG_OVERHEAD
    })
}

/// Declare a `pqIK` KEM suite over `<ParameterSet, Cipher, Hash>`. Rulings
/// 288 items 5 and 9, 289.
///
/// ```text
/// kem_channel! {
///     /// docs
///     pub(crate) Name<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
/// }
/// ```
///
/// Expands, in the caller's module, to hiss's `PqIK` state machine (wire
/// name `"pqIK"`, carrying §5.2's 12-byte payload on message 1); a unit
/// struct `Name` implementing [`KemChannel`], with compile-time assertions
/// tying its sizes to hiss's; and `Name`'s
/// [`KemHandshake`](super::kem_handshake::KemHandshake) impl over that
/// machine, with `Psk = ()`. One invocation per module, since each stamps
/// a type named `PqIK`. Crate-internal: never exported from the crate,
/// reached only through this module's `pub(crate) use`.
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

        $crate::packet::kem_suite::__kem_channel_impl! {
            $(#[$meta])*
            $vis $name < $kem, $cipher, $hash >;
            machine = PqIK;
        }

        $crate::packet::kem_suite::__kem_handshake_impl! {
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
/// The same grammar and expansion as [`kem_channel!`], stamping hiss's
/// `PqIKpsk1` machine (wire name `"pqIKpsk1"`), the marker type with its
/// [`KemChannel`] impl and assertions, and its
/// [`KemHandshake`](super::kem_handshake::KemHandshake) impl, with
/// `Psk = hiss::psk::Psk`. The `psk` token puts no bytes on the wire, so the
/// sizes equal `pqIK`'s over the same triple (ruling 288 item 5: *"Within
/// one parameter set the two patterns' wire lengths coincide"*); the
/// protocol names differ.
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

        $crate::packet::kem_suite::__kem_channel_impl! {
            $(#[$meta])*
            $vis $name < $kem, $cipher, $hash >;
            machine = PqIKpsk1;
        }

        $crate::packet::kem_suite::__kem_handshake_impl! {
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

/// The shared body of [`kem_channel!`] and [`kem_channel_psk!`]: the marker
/// type, its [`KemChannel`] impl and the compile-time ties. Rulings 288
/// item 7, 289 items 4 and 5.
///
/// Every size is written as its derivation, never a literal — the same
/// discipline as `__channel_impl!` in [`super::suite`] — so a suite whose
/// sizes disagree with the formula cannot be declared, and the assertions
/// at the bottom check the formula against hiss for whichever machine was
/// stamped.
macro_rules! __kem_channel_impl {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty >;
        machine = $mach:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        $vis struct $name;

        impl $crate::packet::kem_suite::KemChannel for $name {
            type Kem = $kem;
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
            const CIPHERTEXT_LEN: usize = <$kem as ::hiss::curve::KemCurve>::CIPHERTEXT_SIZE;
            const AEAD_TAG_LEN: usize = <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;

            // Ruling 288 item 7, executed. Message 1 is `skem, e, s` plus
            // the payload: the encapsulation to the responder's static, the
            // ephemeral in clear, the sealed static, the sealed payload.
            // Message 2 is `ekem, skem`: two ciphertexts, the second sealed,
            // and the empty payload's tag.
            const MSG1_LEN: usize = Self::CIPHERTEXT_LEN
                + Self::STATIC_PUBLIC_LEN
                + (Self::STATIC_PUBLIC_LEN + Self::AEAD_TAG_LEN)
                + ($crate::constants::MSG1_PAYLOAD_LEN + Self::AEAD_TAG_LEN);
            const MSG2_LEN: usize = Self::CIPHERTEXT_LEN
                + (Self::CIPHERTEXT_LEN + Self::AEAD_TAG_LEN)
                + Self::AEAD_TAG_LEN;

            const INIT_FRAG_COUNT: usize = $crate::packet::fragment::frag_count(
                Self::MSG1_LEN,
                $crate::constants::kem::INIT_FRAG_OVERHEAD,
            );
            const RESP_FRAG_COUNT: usize = $crate::packet::fragment::frag_count(
                Self::MSG2_LEN,
                $crate::constants::kem::RESP_FRAG_OVERHEAD,
            );
        }

        // Ruling 288 item 7 against hiss's own computed sizes. This is also
        // what ties the `[12]` literal in the token block to
        // `constants::MSG1_PAYLOAD_LEN`, and what pins "the `psk` token puts
        // no bytes on the wire" on a `kem_channel_psk!` suite.
        const _: () = assert!(
            <$name as $crate::packet::kem_suite::KemChannel>::MSG1_LEN == $mach::MSG1_SIZE,
            "ruling 288's KEM MSG1_LEN disagrees with hiss's computed MSG1_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::packet::kem_suite::KemChannel>::MSG2_LEN == $mach::MSG2_SIZE,
            "ruling 288's KEM MSG2_LEN disagrees with hiss's computed MSG2_SIZE"
        );
        // Ruling 288 item 7: "TAG stays 16 on every suite of both families".
        const _: () = assert!(
            <$name as $crate::packet::kem_suite::KemChannel>::AEAD_TAG_LEN
                == $crate::constants::AEAD_TAG_LEN
        );

        // Ruling 289 item 5: every fragment fits one datagram. Chunk 0 is
        // the longest under item 4's near-equal split, so it bounds them
        // all.
        const _: () = assert!(
            $crate::packet::fragment::chunk_len(
                <$name as $crate::packet::kem_suite::KemChannel>::MSG1_LEN,
                <$name as $crate::packet::kem_suite::KemChannel>::INIT_FRAG_COUNT,
                0,
            ) + $crate::constants::kem::INIT_FRAG_OVERHEAD
                <= $crate::constants::MAX_DATAGRAM
        );
        const _: () = assert!(
            $crate::packet::fragment::chunk_len(
                <$name as $crate::packet::kem_suite::KemChannel>::MSG2_LEN,
                <$name as $crate::packet::kem_suite::KemChannel>::RESP_FRAG_COUNT,
                0,
            ) + $crate::constants::kem::RESP_FRAG_OVERHEAD
                <= $crate::constants::MAX_DATAGRAM
        );

        // A KEM message never fits one datagram — ruling 288's reason for
        // not reusing 0x01 / 0x02 for the KEM family.
        const _: () =
            assert!(<$name as $crate::packet::kem_suite::KemChannel>::INIT_FRAG_COUNT >= 2);
        const _: () =
            assert!(<$name as $crate::packet::kem_suite::KemChannel>::RESP_FRAG_COUNT >= 2);

        // Ruling 289 item 6: frag_index is one byte.
        const _: () = assert!(
            <$name as $crate::packet::kem_suite::KemChannel>::INIT_FRAG_COUNT
                <= u8::MAX as usize + 1
        );
        const _: () = assert!(
            <$name as $crate::packet::kem_suite::KemChannel>::RESP_FRAG_COUNT
                <= u8::MAX as usize + 1
        );
    };
}

/// The [`KemHandshake`](super::kem_handshake::KemHandshake) impl that both
/// KEM declarations stamp, beside the marker that `__kem_channel_impl!`
/// declares. Rulings 291 and 292.
///
/// Each verb is the one hiss call the trait documents. The two message reads
/// convert the slice to hiss's fixed-size array first and answer a wrong
/// length with `HandshakeError::MessageTooShort` without calling hiss, as
/// the classical stamp does. The responder's split is
/// `into_unverified()` then `into_datagram_with_epoch`, written as one
/// expression so the unverified transport is never bound to a name.
///
/// The five state names are passed in because `macro_rules` cannot
/// concatenate identifiers, the same reason `__channel_impl!` takes them;
/// `kind` picks the PSK arm of the two helpers below.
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
        impl $crate::packet::kem_handshake::KemHandshake for $name {
            type Initiator<P: ::hiss::provider::KemProvider<$kem>> = $init<P>;
            type InitiatorSent<P: ::hiss::provider::KemProvider<$kem>> = $init_sent<P>;
            type Responder<P: ::hiss::provider::KemProvider<$kem>> = $resp<P>;
            type Msg1Intro<P: ::hiss::provider::KemProvider<$kem>> = $intro<P>;
            type ResponderRead<P: ::hiss::provider::KemProvider<$kem>> = $resp_read<P>;

            type Psk = $psk_ty;

            type Transport = ::hiss::noise::Transport<$mach>;
            type Pending = ::hiss::noise::PendingTransport<$mach>;

            fn initiator<P: ::hiss::provider::KemProvider<$kem>>(
                provider: P,
                prologue: &[u8],
                remote_static: <$kem as ::hiss::curve::Curve>::PublicKey,
            ) -> $init<P> {
                $mach::initiator(provider, prologue, remote_static)
            }

            fn write_msg1<P: ::hiss::provider::KemProvider<$kem>>(
                state: $init<P>,
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
                psk: &Self::Psk,
                payload: &[u8; $crate::constants::MSG1_PAYLOAD_LEN],
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $init_sent<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) = $crate::packet::kem_suite::__kem_write_msg1!(
                    $kind, state, static_key, psk, payload
                )?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg2<P: ::hiss::provider::KemProvider<$kem>>(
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

            fn responder<P: ::hiss::provider::KemProvider<$kem>>(
                provider: P,
                prologue: &[u8],
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
            ) -> ::core::result::Result<$resp<P>, ::hiss::noise::HandshakeError> {
                $mach::responder(provider, prologue, static_key)
            }

            fn read_msg1_intro<P: ::hiss::provider::KemProvider<$kem>>(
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

            fn complete<P: ::hiss::provider::KemProvider<$kem>>(
                mid: $intro<P>,
                psk: &Self::Psk,
            ) -> ::core::result::Result<
                (
                    ::hiss::noise::Claimed<[u8; $crate::constants::MSG1_PAYLOAD_LEN]>,
                    $resp_read<P>,
                ),
                ::hiss::noise::HandshakeError,
            > {
                $crate::packet::kem_suite::__kem_complete!($kind, mid, psk)
            }

            fn write_msg2<P: ::hiss::provider::KemProvider<$kem>>(
                state: $resp_read<P>,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, ::hiss::noise::PendingTransport<$mach>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, pending) = state.write_message_2()?;
                ::core::result::Result::Ok((bytes.to_vec(), pending))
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

            fn into_datagram(
                transport: ::hiss::noise::Transport<$mach>,
                epoch_size: ::core::num::NonZeroU64,
            ) -> (
                ::hiss::noise::DatagramSend<$mach>,
                ::hiss::noise::DatagramRecv<$mach>,
            ) {
                transport.into_datagram_with_epoch(epoch_size)
            }
        }

        // The KEM suite's session half -- the same trait a DH suite
        // implements, with the parameter set's encapsulation key as the
        // peer key. Seal/Open are the datagram halves both splits return
        // (`into_unverified_halves` for the responder's `Pending`,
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
macro_rules! __kem_complete {
    (no_psk, $mid:expr, $psk:expr) => {{
        let _: &() = $psk;
        $mid.complete()
    }};
    (psk, $mid:expr, $psk:expr) => {
        $mid.complete($psk)
    };
}

pub(crate) use {
    __kem_channel_impl, __kem_complete, __kem_handshake_impl, __kem_write_msg1, kem_channel,
    kem_channel_psk,
};
