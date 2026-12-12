//! The pre-AEAD gate for a KEM endpoint (`docs/spec/01-packets.md` PKT-1,
//! lengths in PKT-7).
//!
//! A KEM endpoint admits exactly `{INIT_FRAG, RESP_FRAG, DATA}`; every
//! other type byte (the DH family's `0x01` and `0x02`, the reserved `0x04`
//! and `0x05`, every code from `0x08` up) is a silent drop before mac1 and
//! before any work. A fragment is accepted only at the **exact** length its
//! suite's parameter set and its own `frag_index` prescribe, and a
//! `frag_index` at or above the count is a drop.
//!
//! **"Silent" is complete**, as for the DH gate in [`super`]: no error, no
//! `tracing` event, no counter.
//!
//! # Separate from the DH gate
//!
//! [`classify`](super::classify) does not call this module; a DH
//! endpoint's admitted set is `{0x01, 0x02, 0x03}`. The Data arm below is
//! written again rather than shared with `classify`, and the two arms must
//! agree byte for byte.
//!
//! **Crate-private**, and nothing on the DH path calls it.

use super::Channel;
use super::fragment::{InitFragHeader, RespFragHeader};
use super::kem_suite::{init_frag_len, resp_frag_len};
use super::{DataHeader, unpack};
use crate::constants::{self, kem};

/// A datagram that survived a KEM endpoint's gate ([`classify_kem`]).
///
/// Borrowed throughout, as [`Inbound`](super::Inbound) is: every slice
/// points into the caller's datagram. `preimage` and `ad` are the received
/// bytes verbatim, never a re-encode of a decoded header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KemInbound<'a> {
    /// An `INIT_FRAG` at exactly the length its `frag_index` prescribes.
    InitFrag {
        /// The decoded 7-byte header.
        header: InitFragHeader,
        /// This fragment's chunk of message 1, between the header and mac1.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing
        /// [`MAC1_LEN`](crate::constants::MAC1_LEN) bytes — header **and**
        /// chunk, tag excluded.
        preimage: &'a [u8],
        /// The trailing mac1 tag. Not verified here: the responder verifies
        /// it on its own key before buffering the fragment.
        mac1: &'a [u8],
    },
    /// A `RESP_FRAG` at exactly the length its `frag_index` prescribes.
    RespFrag {
        /// The decoded 11-byte header.
        header: RespFragHeader,
        /// This fragment's chunk of message 2, between the header and mac1.
        chunk: &'a [u8],
        /// mac1's preimage: the datagram less its trailing
        /// [`MAC1_LEN`](crate::constants::MAC1_LEN) bytes.
        preimage: &'a [u8],
        /// The trailing mac1 tag, keyed on the initiator's static.
        mac1: &'a [u8],
    },
    /// A Data packet: `PKT_DATA` is common to both families, and its rule
    /// here is exactly the DH gate's.
    Data {
        /// The decoded 14-byte header.
        header: DataHeader,
        /// The AEAD associated data: the leading
        /// [`DATA_HEADER_LEN`](crate::constants::DATA_HEADER_LEN) bytes of
        /// the datagram, verbatim.
        ad: &'a [u8],
        /// The sealed plaintext with its trailing tag.
        ciphertext: &'a [u8],
    },
}

/// The pre-AEAD gate for a KEM endpoint of suite `K`: classify a received
/// datagram, or drop it.
///
/// `None` **is** the drop: no error, no trace, no counter.
///
/// # Order
///
/// Size cap, then the two leading bytes' presence, then the type byte, then
/// the version byte, then the type's length rule. For a fragment the
/// length rule reads `frag_index` from the header and asks
/// [`init_frag_len`] / [`resp_frag_len`] for that index's exact length;
/// their `None` for an index at or above the count is the only fragment
/// index bound there is, and it is not repeated here.
///
/// Every step that cannot decode is a drop, never a panic: no `unwrap`, no
/// unchecked index, no `unreachable!` — a panic in the DoS gate is a worse
/// failure than a dropped packet.
pub(crate) fn classify_kem<K: Channel>(dgram: &[u8]) -> Option<KemInbound<'_>> {
    // 1. Oversize. Type-independent, so it comes first.
    if dgram.len() > constants::MAX_DATAGRAM {
        return None;
    }

    // 2. Too short to read the type and version bytes.
    let [packet_type, version, ..] = *dgram else {
        return None;
    };

    // 3. The type byte: this family's set, not the DH family's. 0x01 and
    //    0x02 die here exactly as 0x04, 0x05 and 0x08.. do.
    if !matches!(
        packet_type,
        kem::PKT_INIT_FRAG | kem::PKT_RESP_FRAG | constants::PKT_DATA
    ) {
        return None;
    }

    // 4. The version byte. There is no negotiation, ever.
    if version != constants::VERSION {
        return None;
    }

    // 5. Length, per the type.
    match packet_type {
        kem::PKT_INIT_FRAG => {
            let header = unpack::<InitFragHeader>(dgram.get(..kem::INIT_FRAG_HEADER_LEN)?)?;
            if dgram.len() != init_frag_len::<K>(usize::from(header.frag_index))? {
                return None;
            }

            let (preimage, mac1) =
                dgram.split_at_checked(dgram.len().checked_sub(constants::MAC1_LEN)?)?;

            Some(KemInbound::InitFrag {
                header,
                chunk: preimage.get(kem::INIT_FRAG_HEADER_LEN..)?,
                preimage,
                mac1,
            })
        }

        kem::PKT_RESP_FRAG => {
            let header = unpack::<RespFragHeader>(dgram.get(..kem::RESP_FRAG_HEADER_LEN)?)?;
            if dgram.len() != resp_frag_len::<K>(usize::from(header.frag_index))? {
                return None;
            }

            let (preimage, mac1) =
                dgram.split_at_checked(dgram.len().checked_sub(constants::MAC1_LEN)?)?;

            Some(KemInbound::RespFrag {
                header,
                chunk: preimage.get(kem::RESP_FRAG_HEADER_LEN..)?,
                preimage,
                mac1,
            })
        }

        constants::PKT_DATA => {
            // Exactly `classify`'s rule: the tag-only keepalive is the
            // minimum, and telling it apart is post-AEAD work.
            if dgram.len() < constants::DATA_HEADER_LEN + constants::AEAD_TAG_LEN {
                return None;
            }

            let (ad, ciphertext) = dgram.split_at_checked(constants::DATA_HEADER_LEN)?;
            let header = unpack::<DataHeader>(ad)?;

            Some(KemInbound::Data {
                header,
                ad,
                ciphertext,
            })
        }

        // Unreachable: step 3 admitted exactly the three arms above.
        // Written as a drop rather than an `unreachable!()`, as in
        // `classify`.
        _ => None,
    }
}
