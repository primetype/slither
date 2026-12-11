//! The KEM suite matrix's table, generators and fixture: the sibling of
//! `tests/matrix_support` for the KEM family (rulings 288 and 306).
//!
//! A directory module, so cargo does not make it a test target of its own.
//! It is included by `tests/matrix_kem_768.rs` and `tests/matrix_kem_1024.rs`,
//! one parameter set each (twenty suites a file: 2 patterns × 2 ciphers ×
//! 5 hashes), split so that the two crates compile in parallel. Each file
//! also includes `tests/matrix_support` **unedited**, for its cipher and hash
//! rows (`matrix_axes!`) and its axis helpers: the cipher and hash axes are
//! one table for both families.
//!
//! Everything a test here touches is a public, rendered item of slither
//! (`kem_channel!`, `kem_channel_psk!`, `SoftwareKemIdentity`, the endpoint
//! and the KEM accept ladder) plus `testutil`'s fabric. No `#[doc(hidden)]`
//! item is named.
//!
//! # Where the expectations come from
//!
//! **Nothing here reads an expected value back from the code under test.**
//! Every expectation is a literal of the table below, and the literals are
//! SPEC.md's (§2.3's message lengths, §3.6's split, §2.4's encapsulation key
//! lengths), cross-checked in the test against §3.6's near-equal split
//! formula evaluated here. The protocol name is `concat!("Noise_", pattern,
//! "_", set, "_", cipher, "_", hash)` over the table's literals (ruling 288
//! item 9).
//!
//! # What this tier does not see
//!
//! The classical tier 1 prices a sibling at exactly one DH through
//! `CountingIdentity`. The KEM counting provider is crate-private, so a KEM
//! sibling is pinned by its outcome on the wire (the responder sends
//! nothing and no connection exists), not by a count of decapsulations.
//! The in-crate tests pin the counts (`src/packet/kem_seam_tests.rs`).
//!
//! # The siblings, and why the dialled key is the real one
//!
//! A sibling differs from the suite under test in exactly one of cipher,
//! hash, parameter set or pattern. The sibling dials the suite's responder
//! with a key it generates from the responder's own identity seed: within a
//! parameter set that is the responder's real key, which the test asserts
//! first, so the refusal can only come from the suite's difference. A build
//! that ignored the cipher or the hash would make the sibling identical to
//! the suite and the handshake would complete: that is the broken build each
//! sibling test separates, and why a name pin alone is not enough
//! (`tests/matrix_support`'s "What the name pin cannot see").
#![allow(dead_code, unused_macros, unused_imports)]

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
pub use slither::config::Config;
pub use slither::error::{AuthError, ConnectError};
pub use slither::identity::{Identity, PublicKeyOf, SoftwareKemIdentity};
pub use slither::packet::Channel;
pub use slither::prelude::Psk;
pub use slither::shell::{CheckedClaim, Claimed, Connecting, Connection, Endpoint};
pub use slither::testutil::{Network, Spied, Tap, addr_a, addr_b};
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};
use tokio::time::{Instant, sleep_until, timeout_at};

// ══════════════════════════════════════════════════════════════════════
// The table
// ══════════════════════════════════════════════════════════════════════

/// One parameter-set row: module ident, hiss type, the Noise name of the
/// KEM, the encapsulation key length (§2.4), message 1 and message 2 lengths
/// (§2.3, ruling 288), the `INIT_FRAG` and `RESP_FRAG` datagram lengths in
/// `frag_index` order (§3.6's table), and the other set (the parameter-set
/// sibling a file dials each suite from).
#[macro_export]
macro_rules! kem_set_row {
    (mlkem768 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [mlkem768, ::hiss::noise::MlKem768, "MLKEM768",
            pk = 1184, msg1 = 3500, msg2 = 2208,
            frag1 = [1190, 1190, 1189], frag2 = [1131, 1131],
            other = mlkem1024]);
    };
    (mlkem1024 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [mlkem1024, ::hiss::noise::MlKem1024, "MLKEM1024",
            pk = 1568, msg1 = 4748, msg2 = 3168,
            frag1 = [973, 973, 973, 972, 972], frag2 = [1083, 1083, 1083],
            other = mlkem768]);
    };
}

/// The KEM pattern axis (ruling 288: pqIK and pqIKpsk1, nothing else).
#[macro_export]
macro_rules! kem_pattern_axis {
    ($cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)*
            patterns: [
                pqik = "pqIK", others = [pqikpsk1];
                pqikpsk1 = "pqIKpsk1", others = [pqik];
            ]
        );
    };
}

/// A file's one entry point: its own parameter set's twenty suites with
/// their tests, the other set's twenty suites (types only, for the
/// parameter-set sibling), the table's own checks and the file binding.
#[macro_export]
macro_rules! kem_matrix_for {
    ($set:ident) => {
        $crate::kem_set_row!($set => kem_on_set!(tests;));
        $crate::kem_set_row!($set => kem_other_set!());
        $crate::kem_set_row!($set => kem_table_checks!());
    };
}

#[macro_export]
macro_rules! kem_other_set {
    ([$sm:ident, $K:path, $kn:literal, pk = $pk:literal, msg1 = $m1:literal, msg2 = $m2:literal,
      frag1 = [$($f1:literal),*], frag2 = [$($f2:literal),*], other = $so:ident]) => {
        $crate::kem_set_row!($so => kem_on_set!(suites;));
    };
}

#[macro_export]
macro_rules! kem_on_set {
    ($mode:ident; [$sm:ident, $($rest:tt)*]) => {
        pub mod $sm {
            $crate::matrix_axes!(kem_with_patterns!($mode; [$sm, $($rest)*];));
        }
    };
}

/// `matrix_axes!`'s callback: drop its DH pattern axis, take the KEM one.
#[macro_export]
macro_rules! kem_with_patterns {
    ($mode:ident; $s:tt; ciphers: $cs:tt, hashes: $hs:tt, patterns: $dh:tt $(,)?) => {
        $crate::kem_pattern_axis!(kem_ciphers!($mode; $s; ciphers: $cs, hashes: $hs,));
    };
}

#[macro_export]
macro_rules! kem_ciphers {
    (
        $mode:ident; $s:tt;
        ciphers: [$($am:ident : $A:path = $an:literal, others = [$($ao:ident),*]);* $(;)?],
        hashes: $hs:tt,
        patterns: $ps:tt
    ) => {
        $(
            pub mod $am {
                $crate::kem_hashes!($mode; $s; [$am, $A, $an, [$($ao),*]]; $hs; $ps);
            }
        )*
    };
}

#[macro_export]
macro_rules! kem_hashes {
    (
        $mode:ident; $s:tt; $a:tt;
        [$($hm:ident : $H:path = $hn:literal, hashlen = $hl:literal,
            others = [$($ho:ident),*]);* $(;)?];
        $ps:tt
    ) => {
        $(
            pub mod $hm {
                $crate::kem_patterns!($mode; $s; $a; [$hm, $H, $hn, [$($ho),*]]; $ps);
            }
        )*
    };
}

#[macro_export]
macro_rules! kem_patterns {
    (
        $mode:ident; $s:tt; $a:tt; $h:tt;
        [$($p:ident = $pn:literal, others = [$($po:ident),*]);* $(;)?]
    ) => {
        $( $crate::kem_case!($mode; $s; $a; $h; [$p, $pn, [$($po),*]]); )*
    };
}

/// Stamp one suite, named `Suite`, with the macro its pattern picks, and
/// its software identity `Id`.
#[macro_export]
macro_rules! kem_stamp {
    (pqik, $K:path, $A:path, $H:path) => {
        ::slither::kem_channel! { pub Suite<$K, $A, $H>; }
    };
    (pqikpsk1, $K:path, $A:path, $H:path) => {
        ::slither::kem_channel_psk! { pub Suite<$K, $A, $H>; }
    };
}

/// The dial and claim-check verbs per pattern: `connect` and `check_claim`
/// on pqIK, `connect_with` and `check_claim_with` on pqIKpsk1.
#[macro_export]
macro_rules! kem_verbs {
    (pqik) => {
        fn dial(
            ep: &$crate::matrix_kem_support::Endpoint<Self>,
            to: ::std::net::SocketAddr,
            key: $crate::matrix_kem_support::PublicKeyOf<Self>,
            _psk: [u8; 32],
        ) -> Result<
            $crate::matrix_kem_support::Connecting<Self>,
            $crate::matrix_kem_support::ConnectError,
        > {
            ep.connect(to, key)
        }
        async fn check(
            claimed: $crate::matrix_kem_support::Claimed<Self>,
            _psk: [u8; 32],
        ) -> Result<
            $crate::matrix_kem_support::CheckedClaim<Self>,
            $crate::matrix_kem_support::AuthError,
        > {
            claimed.check_claim().await
        }
    };
    (pqikpsk1) => {
        fn dial(
            ep: &$crate::matrix_kem_support::Endpoint<Self>,
            to: ::std::net::SocketAddr,
            key: $crate::matrix_kem_support::PublicKeyOf<Self>,
            psk: [u8; 32],
        ) -> Result<
            $crate::matrix_kem_support::Connecting<Self>,
            $crate::matrix_kem_support::ConnectError,
        > {
            ep.connect_with(to, key, $crate::matrix_kem_support::Psk::from_bytes(psk))
        }
        async fn check(
            claimed: $crate::matrix_kem_support::Claimed<Self>,
            psk: [u8; 32],
        ) -> Result<
            $crate::matrix_kem_support::CheckedClaim<Self>,
            $crate::matrix_kem_support::AuthError,
        > {
            claimed
                .check_claim_with($crate::matrix_kem_support::Psk::from_bytes(psk))
                .await
        }
    };
}

/// Items emitted only for pqIKpsk1.
#[macro_export]
macro_rules! kem_psk_only {
    (pqik; $($t:tt)*) => {};
    (pqikpsk1; $($t:tt)*) => { $($t)* };
}

#[macro_export]
macro_rules! kem_case {
    // ── suite types only (the other parameter set) ────────────────────
    (
        suites;
        [$sm:ident, $K:path, $kn:literal, pk = $pk:literal, msg1 = $m1:literal, msg2 = $m2:literal,
         frag1 = [$($f1:literal),*], frag2 = [$($f2:literal),*], other = $so:ident];
        [$am:ident, $A:path, $an:literal, [$($ao:ident),*]];
        [$hm:ident, $H:path, $hn:literal, [$($ho:ident),*]];
        [$p:ident, $pn:literal, [$($po:ident),*]]
    ) => {
        pub mod $p {
            $crate::kem_stamp!($p, $K, $A, $H);
            $crate::kem_case_impl!(
                [$sm, $kn, $pk, $m1, $m2, [$($f1),*], [$($f2),*]];
                $am; $an; $hm; $hn; $p; $pn
            );
        }
    };

    // ── the suite with its tests ──────────────────────────────────────
    (
        tests;
        [$sm:ident, $K:path, $kn:literal, pk = $pk:literal, msg1 = $m1:literal, msg2 = $m2:literal,
         frag1 = [$($f1:literal),*], frag2 = [$($f2:literal),*], other = $so:ident];
        [$am:ident, $A:path, $an:literal, [$($ao:ident),*]];
        [$hm:ident, $H:path, $hn:literal, [$($ho:ident),*]];
        [$p:ident, $pn:literal, [$($po:ident),*]]
    ) => {
        pub mod $p {
            use $crate::matrix_kem_support as mk;
            $crate::kem_stamp!($p, $K, $A, $H);
            $crate::kem_case_impl!(
                [$sm, $kn, $pk, $m1, $m2, [$($f1),*], [$($f2),*]];
                $am; $an; $hm; $hn; $p; $pn
            );

            /// This suite carries its tests. Only this arm emits it; the
            /// set's `every_suite_of_the_set_carries_its_tests` names it by
            /// path, so a suite stamped as types only fails to build.
            pub const TESTED: &str = <Id as mk::KemCase>::NAME;

            /// The protocol name from the table's literals by the Noise
            /// naming rule, message 1 and 2 lengths (§2.3), the
            /// encapsulation key length (§2.4), and the table's datagram
            /// lengths against §3.6's split evaluated here.
            ///
            /// Broken: the psk macro stamping pqIK (name), the sizes of the
            /// other parameter set, a table row edited out of step with
            /// §3.6.
            #[test]
            fn pins_name_sizes_and_split() {
                mk::pins::<Id>();
            }

            /// Dial, the KEM accept ladder to a `Connection`, the dial
            /// resolving at 0 ns on a perfect fabric, one record each way,
            /// each side holding the other's static; message 1 as
            /// `INIT_FRAG`s and message 2 as `RESP_FRAG`s of §3.6's
            /// lengths, in `frag_index` order, and no DH handshake type.
            ///
            /// Broken: a suite that cannot complete with itself; message 1
            /// sent whole or unevenly split.
            #[tokio::test(start_paused = true)]
            async fn handshake_and_record_each_way() {
                mk::on_local(mk::round::<Id>()).await;
            }

            /// Same parameter set, same hash and pattern, the other
            /// cipher: no handshake completes.
            ///
            /// Broken: a stamp that ignores the cipher (the two suites are
            /// then one, and the handshake completes).
            pub mod cipher_sibling_completes_no_handshake {
                $(
                    #[tokio::test(start_paused = true)]
                    async fn $ao() {
                        $crate::matrix_kem_support::on_local($crate::matrix_kem_support::sibling::<
                            $crate::$sm::$am::$hm::$p::Id,
                            $crate::$sm::$ao::$hm::$p::Id,
                        >("cipher"))
                        .await;
                    }
                )*
            }

            /// Same parameter set, cipher and pattern, another hash: no
            /// handshake completes.
            ///
            /// Broken: a stamp that ignores the hash, or runs one fixed
            /// hash for every row.
            pub mod hash_sibling_completes_no_handshake {
                $(
                    #[tokio::test(start_paused = true)]
                    async fn $ho() {
                        $crate::matrix_kem_support::on_local($crate::matrix_kem_support::sibling::<
                            $crate::$sm::$am::$hm::$p::Id,
                            $crate::$sm::$am::$ho::$p::Id,
                        >("hash"))
                        .await;
                    }
                )*
            }

            /// Same cipher, hash and pattern on the other parameter set:
            /// no handshake completes (§3.6: the other set's fragments die
            /// at the length gate).
            ///
            /// Broken: a stamp that ignores the parameter set.
            #[tokio::test(start_paused = true)]
            async fn parameter_set_sibling_completes_no_handshake() {
                mk::on_local(mk::sibling::<Id, $crate::$so::$am::$hm::$p::Id>("parameter set")).await;
            }

            /// Same parameter set, cipher and hash, the other pattern: no
            /// handshake completes.
            ///
            /// Broken: the two macros stamping one pattern.
            #[tokio::test(start_paused = true)]
            async fn pattern_sibling_completes_no_handshake() {
                $(
                    mk::on_local(mk::sibling::<Id, $crate::$sm::$am::$hm::$po::Id>("pattern")).await;
                )*
            }

            $crate::kem_psk_only!($p;
                /// pqIKpsk1: a responder checking the claim with another
                /// PSK fails `HandshakeFailed` at the claim rung and sends
                /// nothing.
                ///
                /// Broken: a check that ignores its PSK.
                #[tokio::test(start_paused = true)]
                async fn wrong_psk_fails_at_the_claim() {
                    mk::on_local(mk::wrong_psk::<Id>()).await;
                }

                /// This pqIKpsk1 suite carries its wrong-PSK test (named
                /// by path in the set's pin, as `TESTED` is).
                pub const WRONG_PSK_TESTED: &str = <Id as mk::KemCase>::NAME;
            );
        }
    };
}

/// The software identity of the module's `Suite`, and its table row.
#[macro_export]
macro_rules! kem_case_impl {
    (
        [$sm:ident, $kn:literal, $pk:literal, $m1:literal, $m2:literal, [$($f1:literal),*], [$($f2:literal),*]];
        $am:ident; $an:literal; $hm:ident; $hn:literal; $p:ident; $pn:literal
    ) => {
        pub type Id = $crate::matrix_kem_support::SoftwareKemIdentity<Suite>;

        impl $crate::matrix_kem_support::KemCase for Id {
            const NAME: &'static str = concat!(
                stringify!($sm), "::", stringify!($am), "::", stringify!($hm), "::", stringify!($p)
            );
            const PROTOCOL: &'static str = concat!("Noise_", $pn, "_", $kn, "_", $an, "_", $hn);
            const PK: usize = $pk;
            const MSG1: usize = $m1;
            const MSG2: usize = $m2;
            const FRAG1: &'static [usize] = &[$($f1),*];
            const FRAG2: &'static [usize] = &[$($f2),*];

            fn make(seed: [u8; 32]) -> Self {
                $crate::matrix_kem_support::generate::<Suite>(seed)
            }
            $crate::kem_verbs!($p);
        }
    };
}

/// The table's own checks, once per file: the pattern axis, the parameter
/// set row and its `other`, and the file binding.
#[macro_export]
macro_rules! kem_table_checks {
    ([$sm:ident, $K:path, $kn:literal, pk = $pk:literal, msg1 = $m1:literal, msg2 = $m2:literal,
      frag1 = [$($f1:literal),*], frag2 = [$($f2:literal),*], other = $so:ident]) => {
        $crate::kem_pattern_axis!(kem_pattern_axis_complete!());

        /// The file stamps exactly its own parameter set, and the other
        /// set's file exists and stamps exactly the other set (a missing
        /// file fails `include_str!` at build time).
        ///
        /// Broken: a set with no file (its twenty suites silently
        /// absent); a file stamping the other set, or both.
        #[test]
        fn set_files_stamp_their_own_set() {
            $crate::matrix_kem_support::file_stamps(stringify!($sm), $crate::kem_file_src!($sm));
            $crate::matrix_kem_support::file_stamps(stringify!($so), $crate::kem_file_src!($so));
        }

        $crate::kem_set_row!($so => kem_rows_pair_up!($sm $kn));
        $crate::kem_every_suite_tested!($sm);
    };
}

/// The set's twenty suites WITH their tests, written out by hand rather
/// than taken from `matrix_axes!`'s walk: each line names the `TESTED`
/// constant (and, on pqIKpsk1, `WRONG_PSK_TESTED`) that only the `tests`
/// arm of `kem_case!` emits.
#[macro_export]
macro_rules! kem_every_suite_tested {
    ($sm:ident) => {
        /// Forty means forty: every one of the set's twenty suites carries
        /// its tests, and the ten pqIKpsk1 suites their wrong-PSK test.
        ///
        /// Broken: a suite stamped as types only (an arm or a walk that
        /// routes it away from its tests: this target does not build); a
        /// suite's constant answering for another suite (the names below).
        #[test]
        fn every_suite_of_the_set_carries_its_tests() {
            // Positional: `tested[i]` is the constant of `tails[i]`.
            let tested: [&str; 20] = [
                $crate::$sm::chacha::blake2b::pqik::TESTED,
                $crate::$sm::chacha::blake2b::pqikpsk1::TESTED,
                $crate::$sm::chacha::blake2s::pqik::TESTED,
                $crate::$sm::chacha::blake2s::pqikpsk1::TESTED,
                $crate::$sm::chacha::sha256::pqik::TESTED,
                $crate::$sm::chacha::sha256::pqikpsk1::TESTED,
                $crate::$sm::chacha::sha384::pqik::TESTED,
                $crate::$sm::chacha::sha384::pqikpsk1::TESTED,
                $crate::$sm::chacha::sha512::pqik::TESTED,
                $crate::$sm::chacha::sha512::pqikpsk1::TESTED,
                $crate::$sm::aes::blake2b::pqik::TESTED,
                $crate::$sm::aes::blake2b::pqikpsk1::TESTED,
                $crate::$sm::aes::blake2s::pqik::TESTED,
                $crate::$sm::aes::blake2s::pqikpsk1::TESTED,
                $crate::$sm::aes::sha256::pqik::TESTED,
                $crate::$sm::aes::sha256::pqikpsk1::TESTED,
                $crate::$sm::aes::sha384::pqik::TESTED,
                $crate::$sm::aes::sha384::pqikpsk1::TESTED,
                $crate::$sm::aes::sha512::pqik::TESTED,
                $crate::$sm::aes::sha512::pqikpsk1::TESTED,
            ];
            let wrong_psk_tested: [&str; 10] = [
                $crate::$sm::chacha::blake2b::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::chacha::blake2s::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::chacha::sha256::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::chacha::sha384::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::chacha::sha512::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::aes::blake2b::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::aes::blake2s::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::aes::sha256::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::aes::sha384::pqikpsk1::WRONG_PSK_TESTED,
                $crate::$sm::aes::sha512::pqikpsk1::WRONG_PSK_TESTED,
            ];
            let tails: [&str; 20] = [
                "chacha::blake2b::pqik",
                "chacha::blake2b::pqikpsk1",
                "chacha::blake2s::pqik",
                "chacha::blake2s::pqikpsk1",
                "chacha::sha256::pqik",
                "chacha::sha256::pqikpsk1",
                "chacha::sha384::pqik",
                "chacha::sha384::pqikpsk1",
                "chacha::sha512::pqik",
                "chacha::sha512::pqikpsk1",
                "aes::blake2b::pqik",
                "aes::blake2b::pqikpsk1",
                "aes::blake2s::pqik",
                "aes::blake2s::pqikpsk1",
                "aes::sha256::pqik",
                "aes::sha256::pqikpsk1",
                "aes::sha384::pqik",
                "aes::sha384::pqikpsk1",
                "aes::sha512::pqik",
                "aes::sha512::pqikpsk1",
            ];
            let psk_tails: Vec<&str> = tails
                .iter()
                .copied()
                .filter(|t| t.ends_with("::pqikpsk1"))
                .collect();
            for (what, got, want, n) in [
                ("suites", &tested[..], &tails[..], 20),
                ("pqIKpsk1 suites", &wrong_psk_tested[..], &psk_tails[..], 10),
            ] {
                assert_eq!(got.len(), want.len(), "one tail per {what}");
                for (got, tail) in got.iter().zip(want) {
                    assert_eq!(
                        *got,
                        format!("{}::{tail}", stringify!($sm)),
                        "a suite's own name"
                    );
                }
                let mut names = got.to_vec();
                names.sort_unstable();
                names.dedup();
                assert_eq!(names.len(), n, "distinct {what} with their tests");
            }
        }
    };
}

/// The other set's row names this set as its `other`, and the two Noise
/// names are the two the KEM family has.
#[macro_export]
macro_rules! kem_rows_pair_up {
    ($me:ident $my_name:literal [$sm:ident, $K:path, $kn:literal, pk = $pk:literal, msg1 = $m1:literal,
      msg2 = $m2:literal, frag1 = [$($f1:literal),*], frag2 = [$($f2:literal),*], other = $so:ident]) => {
        /// Broken: a set whose `other` is itself or a third set (its
        /// parameter-set sibling would then dial the wrong suite).
        #[test]
        fn parameter_set_rows_pair_up() {
            assert_eq!(stringify!($so), stringify!($me), "the other set's `other`");
            assert_ne!(stringify!($sm), stringify!($me), "a set is its own other");
            let mut names = [$my_name, $kn];
            names.sort_unstable();
            assert_eq!(names, ["MLKEM1024", "MLKEM768"], "the parameter-set axis");
        }
    };
}

/// The source of a set's file.
#[macro_export]
macro_rules! kem_file_src {
    (mlkem768) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/matrix_kem_768.rs"
        ))
    };
    (mlkem1024) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/matrix_kem_1024.rs"
        ))
    };
}

#[macro_export]
macro_rules! kem_pattern_axis_complete {
    (patterns: [$($p:ident = $pn:literal, others = [$($po:ident),*]);* $(;)?]) => {
        /// The pattern axis is exactly pqIK and pqIKpsk1, and each row's
        /// `others` names the other.
        ///
        /// Broken: a pattern row dropped with every mention of it.
        #[test]
        fn pattern_axis_complete() {
            use $crate::matrix_support as ms;
            ms::axis_names("KEM pattern", &[$($pn),*], &["pqIK", "pqIKpsk1"]);
            let patterns = [$(stringify!($p)),*];
            $( ms::others_complete("KEM pattern", stringify!($p), &[$(stringify!($po)),*], &patterns); )*
        }
    };
}

/// `src` holds exactly one `kem_matrix_for!` line, for `set`.
pub fn file_stamps(set: &str, src: &str) {
    let calls: Vec<&str> = src
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("kem_matrix_for!"))
        .collect();
    assert_eq!(
        calls,
        [format!("kem_matrix_for!({set});")],
        "the file for {set} must stamp exactly its own set"
    );
}

// ══════════════════════════════════════════════════════════════════════
// §3.6, written out — never read from the code under test
// ══════════════════════════════════════════════════════════════════════

/// §3.5: `MAX_DATAGRAM`.
pub const MAX_DATAGRAM: usize = 1200;
/// §3.6: an `INIT_FRAG`'s header (7) plus mac1 (16).
pub const INIT_FRAG_OVERHEAD: usize = 23;
/// §3.6: a `RESP_FRAG`'s header (11) plus mac1 (16).
pub const RESP_FRAG_OVERHEAD: usize = 27;
/// §3.1: the packet type bytes.
pub const PKT_INIT: u8 = 0x01;
pub const PKT_RESP: u8 = 0x02;
pub const PKT_DATA: u8 = 0x03;
pub const PKT_INIT_FRAG: u8 = 0x06;
pub const PKT_RESP_FRAG: u8 = 0x07;
/// §3.1: the wire version.
pub const VERSION: u8 = 0x01;

/// §3.6's split of a message of `len` bytes: the fewest fragments that fit
/// `MAX_DATAGRAM` with `overhead`, `len mod n` chunks of `⌈len / n⌉` first,
/// then `⌊len / n⌋`; returned as datagram lengths.
pub fn split(len: usize, overhead: usize) -> Vec<usize> {
    let n = len.div_ceil(MAX_DATAGRAM - overhead);
    let (base, extra) = (len / n, len % n);
    (0..n)
        .map(|i| base + usize::from(i < extra) + overhead)
        .collect()
}

// ══════════════════════════════════════════════════════════════════════
// One suite
// ══════════════════════════════════════════════════════════════════════

/// One stamped suite's software identity and its table row.
pub trait KemCase: Identity + Sized + 'static {
    /// `set::cipher::hash::pattern`, for failure messages.
    const NAME: &'static str;
    /// The Noise protocol name, from the table's literals.
    const PROTOCOL: &'static str;
    /// §2.4: the encapsulation key length.
    const PK: usize;
    /// §2.3: message 1 and message 2 lengths.
    const MSG1: usize;
    const MSG2: usize;
    /// §3.6: datagram lengths in `frag_index` order.
    const FRAG1: &'static [usize];
    const FRAG2: &'static [usize];

    fn make(seed: [u8; 32]) -> Self;
    fn dial(
        ep: &Endpoint<Self>,
        to: SocketAddr,
        key: PublicKeyOf<Self>,
        psk: [u8; 32],
    ) -> Result<Connecting<Self>, ConnectError>;
    async fn check(claimed: Claimed<Self>, psk: [u8; 32]) -> Result<CheckedClaim<Self>, AuthError>;
}

/// The software identity of `S` from a seeded generator.
pub fn generate<S>(seed: [u8; 32]) -> SoftwareKemIdentity<S>
where
    S: Channel<Curve: slither::identity::SoftwareKem>,
{
    SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(seed)).expect("ML-KEM key generation")
}

fn key_bytes<I: KemCase>(id: &I) -> Vec<u8>
where
    PublicKeyOf<I>: AsRef<[u8]>,
{
    id.public_static().as_ref().to_vec()
}

// ══════════════════════════════════════════════════════════════════════
// Seeds and bounds
// ══════════════════════════════════════════════════════════════════════

/// Identity seeds: A dials, B answers.
pub const SEED_A: [u8; 32] = [1; 32];
pub const SEED_B: [u8; 32] = [2; 32];
/// Endpoint RNG seeds.
pub const RNG_A: [u8; 32] = [3; 32];
pub const RNG_B: [u8; 32] = [4; 32];
/// The PSK both sides use on pqIKpsk1, and one that is not it.
pub const PSK: [u8; 32] = [7; 32];
pub const WRONG_PSK: [u8; 32] = [8; 32];
pub const NET_SEED: u64 = 0x5111;
/// How long a refusal is watched: past the dialler's first message-1
/// retransmission (1 s base plus jitter, ruling 297), so the retry is seen
/// refused too.
pub const WINDOW: Duration = Duration::from_secs(2);
/// A bound that never decides a pass; it turns a wait that would hang the
/// paused clock into a failure.
pub const PATIENCE: Duration = Duration::from_secs(300);

pub async fn on_local<F: std::future::Future<Output = ()>>(body: F) {
    LocalSet::new().run_until(body).await;
}

async fn bounded<F: std::future::Future>(t0: Instant, what: &str, fut: F) -> F::Output {
    timeout_at(t0 + PATIENCE, fut)
        .await
        .unwrap_or_else(|_| panic!("{what}: still waiting at t0 + 300 s"))
}

fn endpoint<I: KemCase>(id: I, net: &Network, at: SocketAddr, seed: [u8; 32]) -> Endpoint<I> {
    Endpoint::<I>::builder()
        .identity(id)
        .wire(net.wire(at))
        .config(Config::new())
        .rng_seed(seed)
        .build()
}

/// Every datagram the fabric carried from `from`, as `(type, length)`.
fn shapes(tap: &Tap, from: SocketAddr) -> Vec<(u8, usize)> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.src == from)
        .map(|s| (s.bytes[0], s.bytes.len()))
        .collect()
}

fn sent_by(tap: &Tap, from: SocketAddr) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.src == from)
        .collect()
}

// ══════════════════════════════════════════════════════════════════════
// The bodies
// ══════════════════════════════════════════════════════════════════════

pub fn pins<I: KemCase>()
where
    PublicKeyOf<I>: AsRef<[u8]>,
{
    let name = I::NAME;
    assert_eq!(
        <I::Suite as Channel>::PROTOCOL_NAME,
        I::PROTOCOL,
        "{name}: protocol name"
    );
    assert_eq!(<I::Suite as Channel>::MSG1_LEN, I::MSG1, "{name}: MSG1_LEN");
    assert_eq!(<I::Suite as Channel>::MSG2_LEN, I::MSG2, "{name}: MSG2_LEN");
    assert_eq!(
        key_bytes(&I::make(SEED_A)).len(),
        I::PK,
        "{name}: encapsulation key length"
    );
    assert_eq!(
        split(I::MSG1, INIT_FRAG_OVERHEAD),
        I::FRAG1,
        "{name}: the table's INIT_FRAG lengths are §3.6's split"
    );
    assert_eq!(
        split(I::MSG2, RESP_FRAG_OVERHEAD),
        I::FRAG2,
        "{name}: the table's RESP_FRAG lengths are §3.6's split"
    );
}

pub async fn round<I: KemCase>()
where
    PublicKeyOf<I>: AsRef<[u8]> + Clone,
    <I::Suite as slither::packet::SessionKeys>::RemoteStatic: AsRef<[u8]>,
{
    let name = I::NAME;
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let id_a = I::make(SEED_A);
    let id_b = I::make(SEED_B);
    let pk_a = key_bytes(&id_a);
    let pk_b = key_bytes(&id_b);
    let key_b = id_b.public_static().clone();
    let a = endpoint(id_a, &net, addr_a(), RNG_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), RNG_B));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let answerer = b.clone();
    let claimed_a = pk_a.clone();
    spawn_local(async move {
        let intro = answerer.accept().await.expect("B: an intro");
        let claimed = intro.read_identity().await.expect("B: read_identity");
        let checked = I::check(claimed, PSK).await.expect("B: the claim check");
        assert_eq!(
            checked.claimed_static().as_ref(),
            &claimed_a[..],
            "B: the claimed static is A's"
        );
        let handle = checked.answer().await.expect("B: answer");
        let conn = handle.await.expect("B: confirmed");
        let _ = tx.send(conn);
    });

    let conn_a = bounded(
        t0,
        name,
        I::dial(&a, addr_b(), key_b, PSK).expect("the dial starts"),
    )
    .await
    .unwrap_or_else(|e| panic!("{name}: dial failed: {e:?}"));
    assert_eq!(t0.elapsed(), Duration::ZERO, "{name}: dial Ok at 0 ns");
    let conn_b = bounded(t0, name, rx.recv()).await.expect("B's connection");
    assert_eq!(
        conn_a.remote_static().as_ref(),
        &pk_b[..],
        "{name}: A's peer is B"
    );
    assert_eq!(
        conn_b.remote_static().as_ref(),
        &pk_a[..],
        "{name}: B's peer is A"
    );

    // One record each way.
    conn_a
        .send_message(b"kem matrix a->b")
        .await
        .expect("A sends");
    let got = bounded(t0, name, conn_b.recv_message())
        .await
        .expect("B reads");
    assert_eq!(
        got,
        b"kem matrix a->b".to_vec(),
        "{name}: B read A's record"
    );
    conn_b
        .send_message(b"kem matrix b->a")
        .await
        .expect("B sends");
    let back = bounded(t0, name, conn_a.recv_message())
        .await
        .expect("A reads");
    assert_eq!(
        back,
        b"kem matrix b->a".to_vec(),
        "{name}: A read B's record"
    );

    // The wire, from the fabric's tap.
    let (n, r) = (I::FRAG1.len(), I::FRAG2.len());
    let a_sent = sent_by(&tap, addr_a());
    let b_sent = sent_by(&tap, addr_b());
    let a_shapes = shapes(&tap, addr_a());
    let b_shapes = shapes(&tap, addr_b());
    assert!(
        a_sent.len() > n,
        "{name}: A sent past message 1: {a_shapes:?}"
    );
    assert!(
        b_sent.len() > r,
        "{name}: B sent past message 2: {b_shapes:?}"
    );
    let want1: Vec<(u8, usize)> = I::FRAG1.iter().map(|&l| (PKT_INIT_FRAG, l)).collect();
    let want2: Vec<(u8, usize)> = I::FRAG2.iter().map(|&l| (PKT_RESP_FRAG, l)).collect();
    assert_eq!(a_shapes[..n], want1[..], "{name}: A's message 1");
    assert_eq!(b_shapes[..r], want2[..], "{name}: B's message 2");
    for (i, s) in a_sent[..n].iter().enumerate() {
        assert_eq!(s.bytes[1], VERSION, "{name}: INIT_FRAG {i} version");
        assert_eq!(usize::from(s.bytes[6]), i, "{name}: INIT_FRAG frag_index");
        assert_eq!(
            s.bytes[2..6],
            a_sent[0].bytes[2..6],
            "{name}: one sender_index"
        );
    }
    for (i, s) in b_sent[..r].iter().enumerate() {
        assert_eq!(s.bytes[1], VERSION, "{name}: RESP_FRAG {i} version");
        assert_eq!(usize::from(s.bytes[10]), i, "{name}: RESP_FRAG frag_index");
        assert_eq!(
            s.bytes[6..10],
            a_sent[0].bytes[2..6],
            "{name}: RESP_FRAG's receiver_index is A's sender_index"
        );
    }
    assert_eq!(a_shapes[n].0, PKT_DATA, "{name}: A's next send is Data");
    assert_eq!(b_shapes[r].0, PKT_DATA, "{name}: B's next send is Data");
    for (ty, len) in a_shapes.iter().chain(b_shapes.iter()) {
        assert!(
            *ty != PKT_INIT && *ty != PKT_RESP,
            "{name}: a DH handshake type on a KEM suite"
        );
        assert!(*len <= MAX_DATAGRAM, "{name}: a datagram over 1200 B");
    }
    drop(b);
}

/// `X` answers at B; its sibling `Y` dials from A. Nothing completes: B
/// sends nothing, delivers no connection, and A's dial does not succeed,
/// within `WINDOW` (one message-1 retransmission included).
pub async fn sibling<X: KemCase, Y: KemCase>(axis: &str)
where
    PublicKeyOf<X>: AsRef<[u8]>,
    PublicKeyOf<Y>: AsRef<[u8]> + Clone,
{
    let name = format!("{} vs {} ({axis} sibling)", X::NAME, Y::NAME);
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let id_b = X::make(SEED_B);
    let id_a = Y::make(SEED_A);
    // A's view of B's key: Y's identity from B's seed. Within a parameter
    // set this is B's real key (asserted), so a refusal is the suite's.
    let view_of_b = Y::make(SEED_B);
    if X::PK == Y::PK {
        assert_eq!(
            key_bytes(&view_of_b),
            key_bytes(&id_b),
            "{name}: precondition: A dials B's real key"
        );
    }
    let key = view_of_b.public_static().clone();
    drop(view_of_b);
    let a = endpoint(id_a, &net, addr_a(), RNG_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), RNG_B));

    let outcomes: Rc<RefCell<Vec<String>>> = Rc::default();
    let (tx, mut rx) = mpsc::unbounded_channel::<Connection<X::Suite>>();
    let answerer = b.clone();
    let seen = outcomes.clone();
    spawn_local(async move {
        while let Some(intro) = answerer.accept().await {
            let (seen, tx) = (seen.clone(), tx.clone());
            spawn_local(async move {
                let claimed = match intro.read_identity().await {
                    Ok(c) => c,
                    Err(e) => {
                        let (err, retry) = (e.error().clone(), e.into_retry().is_some());
                        seen.borrow_mut()
                            .push(format!("read_identity: {err:?} retry={retry}"));
                        return;
                    }
                };
                let checked = match X::check(claimed, PSK).await {
                    Ok(c) => c,
                    Err(e) => {
                        seen.borrow_mut().push(format!("check: {e:?}"));
                        return;
                    }
                };
                seen.borrow_mut().push("checked".into());
                if let Ok(handle) = checked.answer().await
                    && let Ok(conn) = handle.await
                {
                    let _ = tx.send(conn);
                }
            });
        }
    });
    let dial = Y::dial(&a, addr_b(), key, PSK).expect("the dial starts");
    let dialled = spawn_local(dial);

    sleep_until(t0 + WINDOW).await;
    assert!(
        sent_by(&tap, addr_b()).is_empty(),
        "{name}: B sent {:?}; its ladder saw {:?}",
        shapes(&tap, addr_b()),
        outcomes.borrow()
    );
    assert!(rx.try_recv().is_err(), "{name}: B delivered a connection");
    assert!(
        !dialled.is_finished(),
        "{name}: A's dial resolved within {WINDOW:?}"
    );
    // Where it dies. Within a parameter set B decapsulates and message 1
    // fails to open at `read_identity`, `Malformed` with no handle back,
    // once per attempt (the first and the retry). Across parameter sets
    // the fragments die at the length gate (§3.6): no intro at all.
    let seen = outcomes.borrow().clone();
    if X::PK == Y::PK {
        assert_eq!(
            seen, ["read_identity: Malformed retry=false"; 2],
            "{name}: B's ladder"
        );
    } else {
        assert!(seen.is_empty(), "{name}: B's ladder saw an intro: {seen:?}");
    }
    dialled.abort();
}

/// The first claim check's outcome and its instant.
type Checked = (Result<(), AuthError>, Duration);

/// pqIKpsk1: B checks A's claim with the wrong PSK.
pub async fn wrong_psk<I: KemCase>()
where
    PublicKeyOf<I>: AsRef<[u8]> + Clone,
{
    let name = I::NAME;
    let t0 = Instant::now();
    let net = Network::seeded(NET_SEED);
    let tap = net.tap();
    let id_b = I::make(SEED_B);
    let key_b = id_b.public_static().clone();
    let a = endpoint(I::make(SEED_A), &net, addr_a(), RNG_A);
    let b = Rc::new(endpoint(id_b, &net, addr_b(), RNG_B));
    let first: Rc<RefCell<Option<Checked>>> = Rc::default();
    let answerer = b.clone();
    let slot = first.clone();
    spawn_local(async move {
        while let Some(intro) = answerer.accept().await {
            let claimed = intro.read_identity().await.expect("read_identity");
            let checked = I::check(claimed, WRONG_PSK).await.map(drop);
            let mut slot = slot.borrow_mut();
            if slot.is_none() {
                *slot = Some((checked, t0.elapsed()));
            }
        }
    });
    let dialled = spawn_local(I::dial(&a, addr_b(), key_b, PSK).expect("the dial starts"));
    sleep_until(t0 + WINDOW).await;
    assert_eq!(
        first.borrow().clone(),
        Some((Err(AuthError::HandshakeFailed), Duration::ZERO)),
        "{name}: the first check fails HandshakeFailed at 0 ns"
    );
    assert!(
        sent_by(&tap, addr_b()).is_empty(),
        "{name}: B sent {:?}",
        shapes(&tap, addr_b())
    );
    assert!(!dialled.is_finished(), "{name}: A's dial resolved");
    dialled.abort();
}
