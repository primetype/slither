//! The first-contact suite: [`first_contact_channel!`](crate::first_contact_channel)
//! and the two step traits it implements.
//!
//! A first-contact suite runs `pqXXpsk1` (`docs/spec/16-first-contact.md`
//! FX-3) over ML-KEM-768 or ML-KEM-1024, with the cipher and the hash taken
//! as parameters the way [`kem_channel!`](crate::kem_channel) takes them.
//! The declaration generates hiss's state machine and a marker type whose
//! message lengths are **derived** from hiss's KEM and cipher constants and
//! asserted at compile time against hiss's own computed sizes.
//!
//! The marker implements [`SessionKeys`](crate::packet::SessionKeys), so a
//! session it yields is an ordinary KEM-family session (FX-9), and the two
//! hidden traits below. It implements neither
//! [`Channel`](crate::packet::Channel) nor
//! [`Handshake`](crate::packet::Handshake): an ordinary endpoint cannot be
//! built over a first-contact suite, and a first-contact endpoint speaks no
//! other pattern (FX-1(1)).
//!
//! The traits and the helper macro are `#[doc(hidden)] pub` because the
//! expansion names them in the caller's crate. They are not public API.

use ::core::num::NonZeroU64;

use hiss::curve::{Curve, KemCurve};
use hiss::noise::HandshakeError;
use hiss::provider::{CryptoKeyProvider, KemProvider};
use hiss::psk::Psk;

use crate::packet::SessionKeys;

/// A first-contact suite: the parameter set, the protocol name and the four
/// message lengths (FX-3(1), FX-3(4)).
///
/// Not public API: macro plumbing. It is `pub` only because
/// [`first_contact_channel!`](crate::first_contact_channel) implements it in
/// the caller's crate, and only that macro implements it. Every constant is
/// written there as its derivation rather than a literal, and the four
/// lengths are asserted against hiss's computed sizes for the machine the
/// macro generated.
///
/// It has no `Channel` or `Handshake` supertrait on purpose: a first-contact
/// suite is not admissible to an ordinary endpoint (FX-1(1)).
///
/// The trait is implemented only by `first_contact_channel!`, which checks
/// the lengths and fragment counts at compile time; a hand-written
/// implementation is not supported.
#[doc(hidden)]
pub trait FirstContactSuite: SessionKeys<RemoteStatic = <Self::Kem as Curve>::PublicKey> {
    /// The ML-KEM parameter set: `MlKem768` or `MlKem1024`. A first-contact
    /// endpoint's static key belongs to this set (FX-10).
    type Kem: KemCurve<PublicKey: AsRef<[u8]> + Clone>;

    /// The Noise protocol name, `"Noise_pqXXpsk1_" key "_" cipher "_" hash`
    /// (FX-3(1)). It differs from every pqIK and pqIKpsk1 name over the same
    /// parameter set, cipher and hash (FX-10(1)).
    const PROTOCOL_NAME: &'static str;

    /// Bytes of message 1: `PK` + 16 (FX-3(4)); 1200 on ML-KEM-768, 1584 on
    /// ML-KEM-1024.
    const MSG1_LEN: usize;

    /// Bytes of message 2: `CT` + (`PK` + 16) + 16 (FX-3(4)); 2304 on
    /// ML-KEM-768, 3168 on ML-KEM-1024.
    const MSG2_LEN: usize;

    /// Bytes of message 3: (`CT` + 16) + (`PK` + 16) + 16 (FX-3(4)); 2320
    /// on ML-KEM-768, 3184 on ML-KEM-1024.
    const MSG3_LEN: usize;

    /// Bytes of message 4: (`CT` + 16) + 16 (FX-3(4)); 1120 on ML-KEM-768,
    /// 1600 on ML-KEM-1024.
    const MSG4_LEN: usize;
}

/// The four steps of a first-contact handshake on each side, over the
/// provider `P` (FX-3(3)).
///
/// Not public API: macro plumbing, implemented by
/// [`first_contact_channel!`](crate::first_contact_channel) for every
/// `P: KemProvider<Self::Kem>`. Each verb is the one hiss transition it
/// names; a state is consumed by the step that reads or writes it, so no
/// message is written twice from one state.
///
/// Every read takes the message as `&[u8]` and answers a wrong length with
/// [`HandshakeError::MessageTooShort`] without calling hiss, so a short or
/// long message reaches no provider. A wrong secret, context, cipher or hash
/// fails [`read_msg1`](FirstContactSteps::read_msg1) at its AEAD open,
/// before any KEM operation (FX-2(5)).
///
/// The two reads that learn a static key (`read_msg2` on the initiator,
/// `read_msg3` on the responder) return it as **claimed**: it is proven only
/// when the handshake completes. `read_msg4` returns the responder's key
/// proven.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub trait FirstContactSteps<P>: FirstContactSuite
where
    P: KemProvider<Self::Kem>,
{
    /// The initiator before message 1.
    type Initiator;
    /// The initiator after message 1, waiting for message 2.
    type InitiatorSent;
    /// The initiator after message 2, before message 3.
    type InitiatorChecking;
    /// The initiator after message 3, waiting for message 4.
    type InitiatorConfirming;
    /// The responder before message 1.
    type Responder;
    /// The responder after message 1, before message 2.
    type ResponderRead;
    /// The responder after message 2, waiting for message 3.
    type ResponderAnswered;
    /// The responder after message 3, before message 4.
    type ResponderProving;

    /// A fresh initiator over `provider`, with the handshake's prologue
    /// (FX-2(4)) mixed into its handshake hash.
    fn initiator(provider: P, prologue: &[u8]) -> Self::Initiator;

    /// Message 1: a new ephemeral key, the secret mixed in by the `psk`
    /// token, and the empty payload's tag (FX-3(3)). One key generation.
    fn write_msg1(
        s: Self::Initiator,
        secret: &Psk,
    ) -> Result<(Vec<u8>, Self::InitiatorSent), HandshakeError>;

    /// Reads message 2 and returns the responder's static key, as claimed,
    /// with the next state. One decapsulation.
    fn read_msg2(
        s: Self::InitiatorSent,
        msg2: &[u8],
    ) -> Result<(Self::RemoteStatic, Self::InitiatorChecking), HandshakeError>;

    /// Message 3: an encapsulation to the responder's static key, then the
    /// initiator's static key, sealed. `static_key` is the provider's handle
    /// to the initiator's static key.
    fn write_msg3(
        s: Self::InitiatorChecking,
        static_key: <P as CryptoKeyProvider<Self::Kem>>::PrivateKey,
    ) -> Result<(Vec<u8>, Self::InitiatorConfirming), HandshakeError>;

    /// Reads message 4, completes the handshake and splits it (FX-3(5)):
    /// the responder's static key, now proven, and the session's two
    /// datagram halves with `epoch` as the rekey epoch. One decapsulation.
    fn read_msg4(
        s: Self::InitiatorConfirming,
        msg4: &[u8],
        epoch: NonZeroU64,
    ) -> Result<(Self::RemoteStatic, Self::Seal, Self::Open), HandshakeError>;

    /// A fresh responder over `provider`, with the handshake's prologue
    /// (FX-2(4)) mixed into its handshake hash.
    fn responder(provider: P, prologue: &[u8]) -> Self::Responder;

    /// Reads message 1 with the window's secret. No KEM operation: a wrong
    /// secret, context, cipher or hash fails here (FX-2(5), FX-3(6)).
    fn read_msg1(
        s: Self::Responder,
        msg1: &[u8],
        secret: &Psk,
    ) -> Result<Self::ResponderRead, HandshakeError>;

    /// Message 2: an encapsulation to the initiator's ephemeral key, then
    /// the responder's static key, sealed. `static_key` is the provider's
    /// handle to the responder's static key.
    fn write_msg2(
        s: Self::ResponderRead,
        static_key: <P as CryptoKeyProvider<Self::Kem>>::PrivateKey,
    ) -> Result<(Vec<u8>, Self::ResponderAnswered), HandshakeError>;

    /// Reads message 3 and returns the initiator's static key, as claimed,
    /// with the next state. One decapsulation.
    fn read_msg3(
        s: Self::ResponderAnswered,
        msg3: &[u8],
    ) -> Result<(Self::RemoteStatic, Self::ResponderProving), HandshakeError>;

    /// Message 4: an encapsulation to the initiator's static key, then the
    /// split (FX-3(5)): the message and the session's two datagram halves
    /// with `epoch` as the rekey epoch. The session is unconfirmed until
    /// the initiator's first record opens (FX-7(8)).
    fn write_msg4(
        s: Self::ResponderProving,
        epoch: NonZeroU64,
    ) -> Result<(Vec<u8>, Self::Seal, Self::Open), HandshakeError>;
}

/// Declare a first-contact suite: `pqXXpsk1` over
/// `<ParameterSet, Cipher, Hash>` (`docs/spec/16-first-contact.md` FX-3).
///
/// ```
/// // The expansion names `::hiss`: a consumer crate depends on hiss itself,
/// // on the line slither does, exactly as for `kem_channel!`.
/// mod fx {
///     slither::first_contact_channel! {
///         /// First contact on ML-KEM-768 with ChaCha20-Poly1305 and BLAKE2s.
///         pub Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
///     }
/// }
/// use slither::first_contact::FirstContactSuite;
/// assert_eq!(fx::Suite::PROTOCOL_NAME, "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s");
/// assert_eq!(
///     (fx::Suite::MSG1_LEN, fx::Suite::MSG2_LEN, fx::Suite::MSG3_LEN, fx::Suite::MSG4_LEN),
///     (1200, 2304, 2320, 1120),
/// );
/// ```
///
/// Pick the other parameter set with `hiss::noise::MlKem1024`, and any
/// cipher (`AesGcm`, `ChaChaPoly`) and hash (`Sha256`, `Sha384`, `Sha512`,
/// `Blake2s`, `Blake2b`) hiss offers. Both peers must declare the same
/// suite: a different cipher or hash fails message 1 at the responder
/// (FX-2(5)). **Your crate must depend on `hiss`**, because the expansion
/// names `::hiss::…` paths.
///
/// Expands, in the caller's module, to hiss's `PqXXpsk1` state machine
/// (wire name `"pqXXpsk1"`, every payload empty, FX-3(2)) and a unit struct
/// `Name` implementing [`SessionKeys`](crate::packet::SessionKeys) and two
/// hidden plumbing traits, with compile-time assertions tying its lengths
/// to hiss's. One invocation per module, since each generates a type named
/// `PqXXpsk1`.
///
/// A first-contact suite is not a [`Channel`](crate::packet::Channel): an
/// ordinary endpoint cannot be built over it. The application declares it
/// beside its ordinary KEM suite on the same parameter set; the static key
/// both use is the same.
///
/// `pqXXpsk1` has no published security proof (FX-3(7)).
#[macro_export]
macro_rules! first_contact_channel {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty > ;
    ) => {
        ::hiss::noise! {
            $vis PqXXpsk1 as "pqXXpsk1"<$kem, $cipher, $hash> {
                -> e, psk
                <- ekem, s
                -> skem, s
                <- skem
            }
        }

        $crate::__first_contact_impl! {
            $(#[$meta])*
            $vis $name < $kem, $cipher, $hash >;
            machine              = PqXXpsk1;
            initiator            = PqXXpsk1InitiatorMsg1;
            initiator_sent       = PqXXpsk1InitiatorMsg2;
            initiator_checking   = PqXXpsk1InitiatorMsg3;
            initiator_confirming = PqXXpsk1InitiatorMsg4;
            responder            = PqXXpsk1ResponderMsg1;
            responder_read       = PqXXpsk1ResponderMsg2;
            responder_answered   = PqXXpsk1ResponderMsg3;
            responder_proving    = PqXXpsk1ResponderMsg4;
        }
    };
}

/// The body of [`first_contact_channel!`](crate::first_contact_channel):
/// the marker type, its `SessionKeys`, `FirstContactSuite` and
/// `FirstContactSteps<P>` impls, and the compile-time ties.
///
/// Every length is written as its derivation, never a literal, and the
/// assertions check the derivation against hiss for the machine generated:
/// a payload on any message line of the token block would change hiss's
/// size and fail the build ("every payload is empty", FX-3(2)).
///
/// Each step is the one hiss call its trait method documents. The reads
/// convert the message to hiss's fixed-size array first and answer a wrong
/// length with `HandshakeError::MessageTooShort` without calling hiss. The
/// responder's split is `into_unverified()` then `into_datagram_with_epoch`,
/// one expression, so the unverified transport is never bound to a name.
///
/// The state names are passed in because `macro_rules` cannot concatenate
/// identifiers.
#[doc(hidden)]
#[macro_export]
macro_rules! __first_contact_impl {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident < $kem:ty, $cipher:ty, $hash:ty >;
        machine              = $mach:ident;
        initiator            = $init:ident;
        initiator_sent       = $init_sent:ident;
        initiator_checking   = $init_checking:ident;
        initiator_confirming = $init_confirming:ident;
        responder            = $resp:ident;
        responder_read       = $resp_read:ident;
        responder_answered   = $resp_answered:ident;
        responder_proving    = $resp_proving:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        $vis struct $name;

        // The session half: the trait every suite implements, with the
        // parameter set's encapsulation key as the peer key. Seal/Open are
        // the datagram halves both splits return.
        impl $crate::packet::SessionKeys for $name {
            type RemoteStatic = <$kem as ::hiss::curve::Curve>::PublicKey;
            type Seal = ::hiss::noise::DatagramSend<$mach>;
            type Open = ::hiss::noise::DatagramRecv<$mach>;

            fn next_counter(seal: &Self::Seal) -> u64 {
                seal.next_counter()
            }

            fn session_id(seal: &Self::Seal) -> &::hiss::noise::SessionId {
                seal.session_id()
            }

            fn seal(
                seal: &mut Self::Seal,
                ad: &[u8],
                plaintext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<(u64, usize), ::hiss::noise::HandshakeError> {
                seal.encrypt_next(ad, plaintext, out)
            }

            fn open(
                open: &mut Self::Open,
                counter: u64,
                ad: &[u8],
                ciphertext: &[u8],
                out: &mut [u8],
            ) -> ::core::result::Result<usize, ::hiss::noise::HandshakeError> {
                open.decrypt_at(counter, ad, ciphertext, out)
            }
        }

        impl $crate::first_contact::FirstContactSuite for $name {
            type Kem = $kem;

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

            // The length formulas of FX-3(4), executed. Message 1 is `e`
            // in clear and the empty payload's tag; message 2 the
            // ciphertext to `e` in clear, the sealed static and the tag;
            // message 3 the sealed ciphertext to the responder's static,
            // the sealed static and the tag; message 4 the sealed
            // ciphertext to the initiator's static and the tag.
            const MSG1_LEN: usize = <$kem as ::hiss::curve::Curve>::PUBLIC_KEY_SIZE
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;
            const MSG2_LEN: usize = <$kem as ::hiss::curve::KemCurve>::CIPHERTEXT_SIZE
                + (<$kem as ::hiss::curve::Curve>::PUBLIC_KEY_SIZE
                    + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE)
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;
            const MSG3_LEN: usize = (<$kem as ::hiss::curve::KemCurve>::CIPHERTEXT_SIZE
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE)
                + (<$kem as ::hiss::curve::Curve>::PUBLIC_KEY_SIZE
                    + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE)
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;
            const MSG4_LEN: usize = (<$kem as ::hiss::curve::KemCurve>::CIPHERTEXT_SIZE
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE)
                + <$cipher as ::hiss::noise::Cipher>::TAG_SIZE;
        }

        // The length formulas against hiss's own computed sizes. A payload
        // on any message line of the token block changes hiss's size and
        // not the formula: "every payload is empty" is a build failure.
        const _: () = assert!(
            <$name as $crate::first_contact::FirstContactSuite>::MSG1_LEN == $mach::MSG1_SIZE,
            "the first-contact MSG1_LEN disagrees with hiss's computed MSG1_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::first_contact::FirstContactSuite>::MSG2_LEN == $mach::MSG2_SIZE,
            "the first-contact MSG2_LEN disagrees with hiss's computed MSG2_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::first_contact::FirstContactSuite>::MSG3_LEN == $mach::MSG3_SIZE,
            "the first-contact MSG3_LEN disagrees with hiss's computed MSG3_SIZE"
        );
        const _: () = assert!(
            <$name as $crate::first_contact::FirstContactSuite>::MSG4_LEN == $mach::MSG4_SIZE,
            "the first-contact MSG4_LEN disagrees with hiss's computed MSG4_SIZE"
        );
        // The tag is 16 bytes on every suite.
        const _: () = assert!(
            <$cipher as ::hiss::noise::Cipher>::TAG_SIZE == $crate::constants::AEAD_TAG_LEN
        );

        // Fragmentation (FX-5). FX1_FRAG has the INIT_FRAG shape and
        // FX2_FRAG to FX4_FRAG the RESP_FRAG shape (FX-4), so their
        // overheads are those two constants.
        const _: () = {
            const LEN: [usize; 4] = [
                <$name as $crate::first_contact::FirstContactSuite>::MSG1_LEN,
                <$name as $crate::first_contact::FirstContactSuite>::MSG2_LEN,
                <$name as $crate::first_contact::FirstContactSuite>::MSG3_LEN,
                <$name as $crate::first_contact::FirstContactSuite>::MSG4_LEN,
            ];
            const OVERHEAD: [usize; 4] = [
                $crate::constants::INIT_FRAG_OVERHEAD,
                $crate::constants::RESP_FRAG_OVERHEAD,
                $crate::constants::RESP_FRAG_OVERHEAD,
                $crate::constants::RESP_FRAG_OVERHEAD,
            ];
            const COUNT: [usize; 4] = [
                $crate::packet::frag_count(LEN[0], OVERHEAD[0]),
                $crate::packet::frag_count(LEN[1], OVERHEAD[1]),
                $crate::packet::frag_count(LEN[2], OVERHEAD[2]),
                $crate::packet::frag_count(LEN[3], OVERHEAD[3]),
            ];
            // A message's bytes on the wire: its length plus one overhead
            // per fragment.
            const WIRE: [usize; 4] = [
                LEN[0] + COUNT[0] * OVERHEAD[0],
                LEN[1] + COUNT[1] * OVERHEAD[1],
                LEN[2] + COUNT[2] * OVERHEAD[2],
                LEN[3] + COUNT[3] * OVERHEAD[3],
            ];

            let mut n = 0;
            while n < 4 {
                // At least one fragment, and the reassembly tables keep
                // one bit per fragment in a `u8` bitmap.
                assert!(
                    COUNT[n] >= 1 && COUNT[n] <= u8::BITS as usize,
                    "a first-contact message needs 1 to 8 fragments"
                );
                // Chunk 0 is the longest under the near-equal split, so it
                // bounds every fragment of the message.
                assert!(
                    $crate::packet::chunk_len(LEN[n], COUNT[n], 0) + OVERHEAD[n]
                        <= $crate::constants::MAX_DATAGRAM,
                    "a first-contact fragment exceeds MAX_DATAGRAM"
                );
                n += 1;
            }

            // The connection's budget at confirmation credits messages 1
            // and 3 and charges messages 2 and 4 (FX-9(5)); what is left
            // must admit one full datagram after confirmation.
            assert!(
                $crate::constants::AMPLIFICATION_FACTOR as usize * (WIRE[0] + WIRE[2])
                    >= WIRE[1] + WIRE[3] + $crate::constants::MAX_DATAGRAM,
                "the first-contact credit does not admit a datagram after confirmation"
            );
        };

        // The provider-consuming steps, for every KEM provider: the
        // `KemProvider` bound is in scope here, so hiss's inherent
        // transitions are callable.
        impl<P: ::hiss::provider::KemProvider<$kem>>
            $crate::first_contact::FirstContactSteps<P> for $name
        {
            type Initiator = $init<P>;
            type InitiatorSent = $init_sent<P>;
            type InitiatorChecking = $init_checking<P>;
            type InitiatorConfirming = $init_confirming<P>;
            type Responder = $resp<P>;
            type ResponderRead = $resp_read<P>;
            type ResponderAnswered = $resp_answered<P>;
            type ResponderProving = $resp_proving<P>;

            fn initiator(provider: P, prologue: &[u8]) -> $init<P> {
                $mach::initiator(provider, prologue)
            }

            fn write_msg1(
                s: $init<P>,
                secret: &::hiss::psk::Psk,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $init_sent<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) = s.write_message_1(secret)?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg2(
                s: $init_sent<P>,
                msg2: &[u8],
            ) -> ::core::result::Result<
                (Self::RemoteStatic, $init_checking<P>),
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
                let next = s.read_message_2(exact)?;
                // The responder's key as claimed; message 4 proves it.
                let claimed = ::core::clone::Clone::clone(next.claimed_static().into_unverified());
                ::core::result::Result::Ok((claimed, next))
            }

            fn write_msg3(
                s: $init_checking<P>,
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $init_confirming<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) = s.write_message_3(static_key)?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg4(
                s: $init_confirming<P>,
                msg4: &[u8],
                epoch: ::core::num::NonZeroU64,
            ) -> ::core::result::Result<
                (Self::RemoteStatic, Self::Seal, Self::Open),
                ::hiss::noise::HandshakeError,
            > {
                let exact: &[u8; $mach::MSG4_SIZE] = match ::core::convert::TryFrom::try_from(msg4)
                {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                let transport = s.read_message_4(exact)?;
                // Message 2 carries `s`, so a completed transport always
                // holds the responder's key; the `None` arm is an error,
                // never a panic.
                let proven = match transport.remote_static() {
                    ::core::option::Option::Some(key) => ::core::clone::Clone::clone(key),
                    ::core::option::Option::None => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                let (seal, open) = transport.into_datagram_with_epoch(epoch);
                ::core::result::Result::Ok((proven, seal, open))
            }

            fn responder(provider: P, prologue: &[u8]) -> $resp<P> {
                $mach::responder(provider, prologue)
            }

            fn read_msg1(
                s: $resp<P>,
                msg1: &[u8],
                secret: &::hiss::psk::Psk,
            ) -> ::core::result::Result<$resp_read<P>, ::hiss::noise::HandshakeError> {
                let exact: &[u8; $mach::MSG1_SIZE] = match ::core::convert::TryFrom::try_from(msg1)
                {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                s.read_message_1(exact, secret)
            }

            fn write_msg2(
                s: $resp_read<P>,
                static_key: <P as ::hiss::provider::CryptoKeyProvider<$kem>>::PrivateKey,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, $resp_answered<P>),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, next) = s.write_message_2(static_key)?;
                ::core::result::Result::Ok((bytes.to_vec(), next))
            }

            fn read_msg3(
                s: $resp_answered<P>,
                msg3: &[u8],
            ) -> ::core::result::Result<
                (Self::RemoteStatic, $resp_proving<P>),
                ::hiss::noise::HandshakeError,
            > {
                let exact: &[u8; $mach::MSG3_SIZE] = match ::core::convert::TryFrom::try_from(msg3)
                {
                    ::core::result::Result::Ok(exact) => exact,
                    ::core::result::Result::Err(_) => {
                        return ::core::result::Result::Err(
                            ::hiss::noise::HandshakeError::MessageTooShort,
                        );
                    }
                };
                let next = s.read_message_3(exact)?;
                // The initiator's key as claimed; its first record proves it.
                let claimed = ::core::clone::Clone::clone(next.claimed_static().into_unverified());
                ::core::result::Result::Ok((claimed, next))
            }

            fn write_msg4(
                s: $resp_proving<P>,
                epoch: ::core::num::NonZeroU64,
            ) -> ::core::result::Result<
                (::std::vec::Vec<u8>, Self::Seal, Self::Open),
                ::hiss::noise::HandshakeError,
            > {
                let (bytes, pending) = s.write_message_4()?;
                let (seal, open) = pending.into_unverified().into_datagram_with_epoch(epoch);
                ::core::result::Result::Ok((bytes.to_vec(), seal, open))
            }
        }
    };
}
