//! The suite matrix's shared table, generators and fixture.
//!
//! A directory module (`tests/matrix_support/mod.rs`), so cargo does not
//! treat it as a test target of its own. It is included by
//! `tests/matrix_noise.rs` (tier 1, every combination at Noise level) and by
//! the five `tests/matrix_shell_<curve>.rs` files (tier 2, the shell story on
//! the paused clock). Which combination gets which tier, and the measured
//! cost that decided it, is stated at the top of `tests/matrix_noise.rs`.
//!
//! # Where the expectations come from
//!
//! **Nothing here reads an expected value back from the code under test.**
//! Every expectation is either a literal in the table below or one of
//! SPEC.md §2.3's formulas evaluated in this file over the table's literal
//! `PK` and the literal `TAG` = 16:
//!
//! ```text
//! MSG1_LEN        = PK + (PK + TAG) + (MSG1_PAYLOAD_LEN + TAG)
//! MSG2_LEN        = PK + TAG
//! INIT_PACKET_LEN = 6  + MSG1_LEN + 16
//! RESP_PACKET_LEN = 10 + MSG2_LEN + 16
//! ```
//!
//! The protocol name is `concat!("Noise_", pattern, "_", curve, "_",
//! cipher, "_", hash)` over the table's literals — the Noise naming rule.
//! `"P256"`, `"P384"`, `"P521"`, `"25519"`, `"448"`, `"ChaChaPoly"`,
//! `"AESGCM"`, `"BLAKE2b"`, `"SHA512"`, `"IK"` and `"IKpsk1"` are already
//! pinned elsewhere (`spec_curves.rs`, `spec_packet.rs`, `story_curves.rs`);
//! `"BLAKE2s"` and `"SHA256"` were pinned by nobody before this matrix and
//! are the Noise specification's own names. A red on either is an interop
//! break to report, not an expectation to update.
//!
//! `"SHA384"` is **not** a Noise specification name: the specification has
//! no SHA-384, and its HASHLEN of 48 lies outside the specification's 32 or
//! 64. It is hiss 0.5.4's `Sha384::NAME`, also stated by the `channel!`
//! doctest in `src/packet/suite.rs`
//! (`"Noise_IK_P384_AESGCM_SHA384"`). A red here is a change of hiss's
//! name, and so of every `Sha384` suite's handshake hash — report it.
//!
//! Each hash row also carries a literal `hashlen` (32, 48 or 64): the
//! session id is hiss's `session_id` (tier 1 checks slither returns exactly
//! that value), which hiss documents as the final handshake hash, so its
//! measured length follows the hash the machine runs, not the name it was
//! given.
//!
//! # What the name pin cannot see, and what does
//!
//! `Channel::PROTOCOL_NAME` is **slither's own const**, built from the same
//! macro parameters as the machine it hands to hiss; hiss exposes no
//! accessor for the name it actually seeds the handshake hash with. So a
//! `channel!` that passed hiss the wrong cipher or hash would still pin the
//! right name — the scout measured exactly that (mutation M1: `channel!`
//! ignores `$cipher`; M2: both macros ignore `$hash`; every name pin and
//! every establish test stayed green). **The one-component sibling
//! negatives are what pin hiss's seeding**: a build that ignores a
//! parameter makes the sibling *identical* to this suite, and its msg1 then
//! opens instead of dying at the first AEAD open. Do not drop them as
//! redundant with the name pin.
//!
//! # The generator
//!
//! `macro_rules!` cannot concatenate identifiers, and each module can hold
//! one `channel!`/`channel_psk!` (each stamps a type named `IK` or
//! `IKpsk1`), so the cartesian product is nested modules:
//! `p384::aes::blake2s::ikpsk1::Suite`. A one-component sibling is then an
//! absolute path with one segment swapped, and a generated test's full name
//! carries its combination, e.g.
//! `p384::aes::blake2s::ikpsk1::hash_sibling_dies_at_probe::sha256`.

#![allow(dead_code, unused_macros, unused_imports)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

pub use hiss::psk::Psk;
pub use slither::config::Config;
pub use slither::error::{AuthError, ConnectError, IntroError};
pub use slither::identity::{Identity, SoftwareCurve};
pub use slither::packet::handshake::PublicKeyFor;
pub use slither::packet::{Channel, Handshake};
pub use slither::shell::{Connection, Endpoint, RecvStream, SendStream};
pub use slither::testutil::{CountingIdentity, DhCounter, Network, Spied, Tap, local, settle};

// ══════════════════════════════════════════════════════════════════════
// The table — the one place every literal of the matrix lives
// ══════════════════════════════════════════════════════════════════════

/// One curve row: module ident, hiss type, Noise DH name, `PK` (§2.3/§2.4,
/// the canonical public-key length), whether the encoding is SEC1
/// uncompressed (`0x04 ‖ X ‖ Y`, §2.4), and the **next** curve — the
/// curve-flip sibling the shell tier dials each combination from (a cycle,
/// so every curve is somebody's next).
///
/// `PK` values are the curves' public-key sizes (hiss `PUBLIC_KEY_SIZE`,
/// already pinned as literals by `spec_curves.rs`): P-256 65, P-384 97,
/// P-521 133, X25519 32, X448 56.
#[macro_export]
macro_rules! matrix_curve {
    (p256 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [p256, ::hiss::noise::P256, "P256", 65, true, p384]);
    };
    (p384 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [p384, ::hiss::noise::P384, "P384", 97, true, p521]);
    };
    (p521 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [p521, ::hiss::noise::P521, "P521", 133, true, x25519]);
    };
    (x25519 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [x25519, ::hiss::noise::X25519, "25519", 32, false, x448]);
    };
    (x448 => $cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)* [x448, ::hiss::noise::X448, "448", 56, false, p256]);
    };
}

/// The three same-curve axes. Each row carries its module ident, its hiss
/// type (none for the pattern, which picks the macro), its literal Noise
/// name, and **every other value on its axis** — the one-component
/// neighbours a combination is tested against. `matrix_axes_complete!`
/// (a tier-1 test) checks that each `others` list is exactly its axis minus
/// its own row: a sibling test exists only because its ident is listed.
///
/// A hash row also carries `hashlen`, the hash's output length (Noise
/// `HASHLEN`) as a literal: the session id is hiss's `SessionId`
/// (re-exported by slither; tier 1 checks slither's id equals hiss's own
/// accessor on the same seal), which
/// hiss documents as the final handshake hash `h`, so its measured length
/// follows the hash's *type* and not its name. BLAKE2s and SHA-256 are 32,
/// SHA-384 48, BLAKE2b and SHA-512 64 — the published output sizes of the
/// functions. It is not the only such observable: the hash siblings follow
/// the type too, and they are the ones that catch a macro running one fixed
/// hash for every row — on that hash's own rows the length is right
/// (measured when SHA-384 joined the matrix: a `noise!` stamped `Sha384`
/// whatever the row).
#[macro_export]
macro_rules! matrix_axes {
    ($cb:ident ! ( $($a:tt)* )) => {
        $crate::$cb!($($a)*
            ciphers: [
                chacha: ::hiss::noise::ChaChaPoly = "ChaChaPoly", others = [aes];
                aes: ::hiss::noise::AesGcm = "AESGCM", others = [chacha];
            ],
            hashes: [
                blake2b: ::hiss::noise::Blake2b = "BLAKE2b", hashlen = 64,
                    others = [blake2s, sha256, sha384, sha512];
                blake2s: ::hiss::noise::Blake2s = "BLAKE2s", hashlen = 32,
                    others = [blake2b, sha256, sha384, sha512];
                sha256: ::hiss::noise::Sha256 = "SHA256", hashlen = 32,
                    others = [blake2b, blake2s, sha384, sha512];
                sha384: ::hiss::noise::Sha384 = "SHA384", hashlen = 48,
                    others = [blake2b, blake2s, sha256, sha512];
                sha512: ::hiss::noise::Sha512 = "SHA512", hashlen = 64,
                    others = [blake2b, blake2s, sha256, sha384];
            ],
            patterns: [
                ik = "IK", others = [ikpsk1];
                ikpsk1 = "IKpsk1", others = [ik];
            ],
        );
    };
}

/// The pre-shared key a combination dials and authenticates with: `()` on
/// `IK`, a fixed 32-byte key on `IKpsk1`.
#[macro_export]
macro_rules! matrix_psk {
    (ik) => {
        ()
    };
    (ikpsk1) => {
        $crate::matrix_support::the_psk()
    };
}

/// Stamp one suite, named `Suite`, with the macro its pattern picks.
#[macro_export]
macro_rules! matrix_stamp {
    (ik, $C:path, $A:path, $H:path) => {
        ::slither::channel! { pub Suite<$C, $A, $H>; }
        impl $crate::matrix_support::Keyed for Suite {
            fn psk() -> Self::Psk {}
        }
    };
    (ikpsk1, $C:path, $A:path, $H:path) => {
        ::slither::channel_psk! { pub Suite<$C, $A, $H>; }
        impl $crate::matrix_support::Keyed for Suite {
            fn psk() -> Self::Psk {
                $crate::matrix_support::the_psk()
            }
        }
    };
}

/// One tier-1 test over the table itself (`matrix_axes!(matrix_axes_complete!())`
/// in `tests/matrix_noise.rs`); both tiers read the same table, so it
/// guards both.
///
/// Broken tables caught: a row's `others` list missing a value of its axis
/// (that one-component sibling test silently not generated in either tier
/// — e.g. `sha384` dropped from `blake2s`'s list), listing itself, or
/// listing a value twice; two rows of one axis stamping the same hiss type
/// (e.g. the `sha384` row aliased to `Sha512` — the per-combination name
/// and `hashlen` pins catch it too, from the other side); the hash axis not
/// being exactly hiss's five hashes, the cipher axis its two ciphers, the
/// pattern axis `IK` and `IKpsk1` (a row deleted together with every
/// mention of it, which the `others` check alone cannot see).
#[macro_export]
macro_rules! matrix_axes_complete {
    (
        ciphers: [$($am:ident : $A:path = $an:literal, others = [$($ao:ident),*]);* $(;)?],
        hashes: [$($hm:ident : $H:path = $hn:literal, hashlen = $hl:literal,
            others = [$($ho:ident),*]);* $(;)?],
        patterns: [$($p:ident = $pn:literal, others = [$($po:ident),*]);* $(;)?] $(,)?
    ) => {
        #[test]
        fn axes_complete_and_distinct() {
            use std::any::TypeId;
            use $crate::matrix_support as ms;
            ms::axis_names("cipher", &[$($an),*], &["AESGCM", "ChaChaPoly"]);
            ms::axis_names(
                "hash",
                &[$($hn),*],
                &["BLAKE2b", "BLAKE2s", "SHA256", "SHA384", "SHA512"],
            );
            ms::axis_names("pattern", &[$($pn),*], &["IK", "IKpsk1"]);
            ms::axis_types_distinct("cipher", &[$((stringify!($am), TypeId::of::<$A>())),*]);
            ms::axis_types_distinct("hash", &[$((stringify!($hm), TypeId::of::<$H>())),*]);
            let ciphers = [$(stringify!($am)),*];
            $( ms::others_complete("cipher", stringify!($am), &[$(stringify!($ao)),*], &ciphers); )*
            let hashes = [$(stringify!($hm)),*];
            $( ms::others_complete("hash", stringify!($hm), &[$(stringify!($ho)),*], &hashes); )*
            let patterns = [$(stringify!($p)),*];
            $( ms::others_complete("pattern", stringify!($p), &[$(stringify!($po)),*], &patterns); )*
        }
    };
}

/// The axis's literal names, as a set, are exactly `want`.
pub fn axis_names(axis: &str, names: &[&str], want: &[&str]) {
    let mut got = names.to_vec();
    got.sort_unstable();
    let mut want = want.to_vec();
    want.sort_unstable();
    assert_eq!(got, want, "the {axis} axis");
}

/// No two rows of one axis stamp the same hiss type.
pub fn axis_types_distinct(axis: &str, rows: &[(&str, std::any::TypeId)]) {
    for (i, (a, ta)) in rows.iter().enumerate() {
        for (b, tb) in &rows[i + 1..] {
            assert!(ta != tb, "the {axis} rows `{a}` and `{b}` stamp one type");
        }
    }
}

/// `others` is exactly `axis` minus `row`: no value missing, none twice,
/// not the row itself.
pub fn others_complete(axis: &str, row: &str, others: &[&str], all: &[&str]) {
    let mut got = others.to_vec();
    got.sort_unstable();
    let mut want: Vec<&str> = all.iter().copied().filter(|v| *v != row).collect();
    want.sort_unstable();
    assert_eq!(
        got, want,
        "the {axis} row `{row}`: `others` must list every other {axis}, once"
    );
}

/// Items emitted only for the `IKpsk1` pattern.
#[macro_export]
macro_rules! matrix_psk_only {
    (ik; $($t:tt)*) => {};
    (ikpsk1; $($t:tt)*) => { $($t)* };
}

// ── the cartesian expansion ───────────────────────────────────────────
//
// `matrix_curves!(mode; c1 c2 …)` → one `matrix_curve!` lookup per curve →
// `matrix_on_curve!` → `matrix_axes!` → `matrix_ciphers!` →
// `matrix_hashes!` → `matrix_patterns!` → `matrix_case!(mode; …)`. Each
// level takes its own list and hands the remaining lists down as `tt`s.
//
// Modes: `noise` (tier 1 tests), `shell` (tier 2 tests), `suites` (the
// suite types only — the curve-flip initiators a shell file needs).

#[macro_export]
macro_rules! matrix_curves {
    ($mode:ident; $($c:ident)*) => {
        $( $crate::matrix_curve!($c => matrix_on_curve!($mode;)); )*
    };
}

#[macro_export]
macro_rules! matrix_on_curve {
    ($mode:ident; $c:tt) => {
        $crate::matrix_axes!(matrix_ciphers!($mode; $c;));
    };
}

#[macro_export]
macro_rules! matrix_ciphers {
    (
        $mode:ident;
        [$cm:ident, $C:path, $cn:literal, $pk:literal, $sec1:literal, $cnext:ident];
        ciphers: [$($am:ident : $A:path = $an:literal, others = [$($ao:ident),*]);* $(;)?],
        hashes: $hs:tt,
        patterns: $ps:tt $(,)?
    ) => {
        pub mod $cm {
            /// This curve's literal row, as §2.3's inputs.
            pub const SHAPE: $crate::matrix_support::Shape =
                $crate::matrix_support::Shape { pk: $pk, sec1: $sec1 };
            $crate::matrix_curve_items!($mode; $cm);
            $(
                pub mod $am {
                    $crate::matrix_hashes!(
                        $mode;
                        [$cm, $C, $cn, $pk, $sec1, $cnext];
                        [$am, $A, $an, [$($ao),*]];
                        $hs;
                        $ps
                    );
                }
            )*
        }
    };
}

/// Per-curve items, by mode. Tier 1 carries the curve → file half of the
/// shell-file binding (`matrix_shell_for!` carries file → curve): this
/// curve's `tests/matrix_shell_<curve>.rs` must exist (a missing file fails
/// `include_str!` at build time) and stamp exactly this curve.
#[macro_export]
macro_rules! matrix_curve_items {
    (noise; $cm:ident) => {
        /// Broken builds caught: a curve with no shell file (its tier 2
        /// silently absent); a shell file stamping another curve, or more
        /// than one.
        #[test]
        fn shell_file_stamps_this_curve() {
            const FILE: &str = concat!("tests/matrix_shell_", stringify!($cm), ".rs");
            let src = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/matrix_shell_",
                stringify!($cm),
                ".rs"
            ));
            let calls: Vec<&str> = src
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("matrix_shell_for!"))
                .collect();
            assert_eq!(
                calls,
                [concat!("matrix_shell_for!(", stringify!($cm), ");")],
                "{FILE} must stamp exactly its own curve"
            );
        }
    };
    ($mode:ident; $cm:ident) => {};
}

#[macro_export]
macro_rules! matrix_hashes {
    (
        $mode:ident; $c:tt; $a:tt;
        [$($hm:ident : $H:path = $hn:literal, hashlen = $hl:literal,
            others = [$($ho:ident),*]);* $(;)?];
        $ps:tt
    ) => {
        $(
            pub mod $hm {
                $crate::matrix_patterns!($mode; $c; $a; [$hm, $H, $hn, $hl, [$($ho),*]]; $ps);
            }
        )*
    };
}

#[macro_export]
macro_rules! matrix_patterns {
    (
        $mode:ident; $c:tt; $a:tt; $h:tt;
        [$($p:ident = $pn:literal, others = [$($po:ident),*]);* $(;)?]
    ) => {
        $( $crate::matrix_case!($mode; $c; $a; $h; [$p, $pn, [$($po),*]]); )*
    };
}

#[macro_export]
macro_rules! matrix_case {
    // ── suite types only ──────────────────────────────────────────────
    (
        suites;
        [$cm:ident, $C:path, $cn:literal, $pk:literal, $sec1:literal, $cnext:ident];
        [$am:ident, $A:path, $an:literal, [$($ao:ident),*]];
        [$hm:ident, $H:path, $hn:literal, $hl:literal, [$($ho:ident),*]];
        [$p:ident, $pn:literal, [$($po:ident),*]]
    ) => {
        pub mod $p {
            $crate::matrix_stamp!($p, $C, $A, $H);
        }
    };

    // ── tier 1: Noise level ───────────────────────────────────────────
    (
        noise;
        [$cm:ident, $C:path, $cn:literal, $pk:literal, $sec1:literal, $cnext:ident];
        [$am:ident, $A:path, $an:literal, [$($ao:ident),*]];
        [$hm:ident, $H:path, $hn:literal, $hl:literal, [$($ho:ident),*]];
        [$p:ident, $pn:literal, [$($po:ident),*]]
    ) => {
        pub mod $p {
            use $crate::matrix_support as ms;
            $crate::matrix_stamp!($p, $C, $A, $H);

            /// The protocol name, from the table's literals by the Noise
            /// naming rule, and §2.3's six sizes evaluated in the test over
            /// the literal `PK` and `TAG` = 16.
            ///
            /// Broken builds caught: a macro that stamps the wrong name
            /// string (a parameter dropped, reordered or misspelt in the
            /// name); a size formula that is not §2.3's on this curve (a
            /// P-256 constant left in, a per-suite `TAG`, a header length
            /// that moved — the reference row is the wire pin, and a red
            /// there needs a ruling); `Channel::{Curve, Cipher, Hash}`
            /// reporting another type than the row stamped (mutant M5b).
            /// **Not** caught here: a machine seeded with a different name
            /// than this const — see the siblings.
            #[test]
            fn pins_name_sizes_and_types() {
                ms::pins::<Suite, $C, $A, $H>(
                    concat!("Noise_", $pn, "_", $cn, "_", $an, "_", $hn),
                    $crate::$cm::SHAPE,
                );
            }

            /// The whole Noise exchange through slither's public
            /// `packet::Handshake` impl for this suite: msg1 and msg2 at
            /// their literal §2.3 lengths, the staged ladder priced
            /// 1 → 2 → 4 DH on the responder and 2 → 4 on the initiator
            /// (equalities), the claimed static and msg1's payload
            /// recovered, then one sealed datagram each way with a 16-byte
            /// tag, and both halves' session id equal, equal to hiss's own
            /// `session_id` accessor on the same seal, and the row's literal
            /// `hashlen` bytes long; then a second session between the same
            /// statics, on fresh ephemerals, whose id differs from the first
            /// (ruling 89's pair).
            ///
            /// Broken builds caught: a combination whose generated impl
            /// does not interoperate with itself (wrong state threading, a
            /// psk mixed on one side only); a staged read that pays DH
            /// eagerly or skips one; a transport split that does not agree;
            /// a row (or a macro) that stamps a hash of another output
            /// length than its label's — e.g. a `sha384` row whose type is
            /// `Sha512` or `Sha256` (the name pin above catches the same
            /// row by its name; this catches it by what the type does); a
            /// `session_id` that is a constant of the right length (measured
            /// when SHA-384 joined: agreement and length both pass it, the
            /// second session does not); a `session_id` that is fresh,
            /// agreed and of the right length but not hiss's value (mutant
            /// M9: hiss's id with one bit flipped — only the hiss-accessor
            /// equality catches it).
            #[test]
            fn noise_handshake_and_transport() {
                // hiss's own accessor, called on the concrete seal: here
                // `<Suite as Handshake>::Seal` resolves to hiss's
                // `DatagramSend`, which the generic body (where `Seal` is
                // an unbounded associated type) cannot name.
                ms::noise_positive::<Suite>($crate::$cm::SHAPE, $hl, |s| s.session_id().clone());
            }

            $crate::matrix_psk_only!($p;
                /// msg1 written under a different pre-shared key: the
                /// claimed static is still read at 1 DH (the `psk` token
                /// sits after `s`), and `complete` with this side's key
                /// fails at exactly 2 DH.
                ///
                /// Broken build caught: a `channel_psk!` whose machine never
                /// mixes the key (the wrong key would complete).
                #[test]
                fn noise_wrong_psk_fails_at_two_dh() {
                    ms::noise_wrong_psk::<Suite>();
                }
            );

            /// msg1 from each **other cipher** over this curve, hash and
            /// pattern, aimed at this suite's static: rejected by
            /// `read_msg1_intro` at exactly 1 DH (the `es` paid before the
            /// first AEAD open, §2.2), at the same literal msg1 length.
            ///
            /// Broken build caught: a macro that ignores `$cipher` — the
            /// sibling is then this very suite and its msg1 opens.
            pub mod cipher_sibling_rejected {
                $(
                    #[test]
                    fn $ao() {
                        $crate::matrix_support::noise_sibling_rejected::<
                            super::Suite,
                            $crate::$cm::$ao::$hm::$p::Suite,
                        >($crate::$cm::SHAPE);
                    }
                )*
            }

            /// msg1 from each **other hash** (all four), same curve,
            /// cipher and pattern: rejected at exactly 1 DH.
            ///
            /// Broken build caught: a macro that ignores `$hash` (measured
            /// as mutation M2: before this matrix the whole suite stayed
            /// green under it), or that confuses two hashes of one output
            /// length (BLAKE2s/SHA-256, BLAKE2b/SHA-512 — every ordered
            /// pair is here, not only a cycle); a `sha384` row aliased to
            /// another hash's type (its sibling is then itself and opens).
            pub mod hash_sibling_rejected {
                $(
                    #[test]
                    fn $ho() {
                        $crate::matrix_support::noise_sibling_rejected::<
                            super::Suite,
                            $crate::$cm::$am::$ho::$p::Suite,
                        >($crate::$cm::SHAPE);
                    }
                )*
            }

            /// msg1 from the **other pattern** over the same triple:
            /// rejected at exactly 1 DH. The `psk` token puts no byte on
            /// the wire, so the length coincides; only the protocol name
            /// (and so the initial handshake hash) separates them.
            ///
            /// Broken build caught: `channel_psk!` stamping the `IK`
            /// pattern (or the name only), or `channel!` stamping `IKpsk1`.
            pub mod pattern_sibling_rejected {
                $(
                    #[test]
                    fn $po() {
                        $crate::matrix_support::noise_sibling_rejected::<
                            super::Suite,
                            $crate::$cm::$am::$hm::$po::Suite,
                        >($crate::$cm::SHAPE);
                    }
                )*
            }
        }
    };

    // ── tier 2: the shell story on the paused clock ───────────────────
    (
        shell;
        [$cm:ident, $C:path, $cn:literal, $pk:literal, $sec1:literal, $cnext:ident];
        [$am:ident, $A:path, $an:literal, [$($ao:ident),*]];
        [$hm:ident, $H:path, $hn:literal, $hl:literal, [$($ho:ident),*]];
        [$p:ident, $pn:literal, [$($po:ident),*]]
    ) => {
        pub mod $p {
            use $crate::matrix_support as ms;
            $crate::matrix_stamp!($p, $C, $A, $H);

            /// Two endpoints of this suite over `FlakyWire` on the paused
            /// clock: §6.1's ladder priced 0 → 1 → 2 → 4 on the responder
            /// and 4 on the initiator (equalities), exactly one INIT and one
            /// RESP measured on the tap at §2.3's literal lengths, SEC1
            /// ephemerals on the NIST curves, fresh ephemerals, both
            /// connections' `session_id()` equal and the row's literal
            /// `hashlen` bytes long, then 8 KiB each way on a bidirectional
            /// stream and one datagram each way.
            ///
            /// Broken builds caught: the combination wired but not working
            /// end to end; packet framing that uses another curve's sizes
            /// or a compressed point; an eager or shortcut ladder; session
            /// keys that survive one packet; an identity whose key does not
            /// match its advertised static; a hash of another output length
            /// than the row's label behind the shell.
            #[tokio::test(start_paused = true)]
            async fn establishes_prices_the_ladder_and_carries_traffic() {
                ms::local(async {
                    let net = ms::Network::seeded(0x5EED_0001);
                    let tap = net.tap();
                    let a = ms::node::<Suite>(&net, 0xA1, ms::addr(1, 4001));
                    let b = ms::node::<Suite>(&net, 0xB2, ms::addr(2, 4002));
                    ms::establish_and_carry(&tap, a, b, $crate::$cm::SHAPE, $hl, module_path!())
                        .await;
                })
                .await;
            }

            $crate::matrix_psk_only!($p;
                /// A dialler holding a different pre-shared key: the Intro
                /// surfaces at 0 DH, the claimed static is read at 1, and
                /// `authenticate_with` this side's key is
                /// `AuthError::HandshakeFailed` at exactly 2 DH, with no
                /// RESP ever on the wire.
                ///
                /// Broken build caught: a pairing suite whose machine
                /// ignores the key (authentication succeeds and a RESP
                /// goes out).
                #[tokio::test(start_paused = true)]
                async fn wrong_psk_refused_at_two_dh() {
                    ms::local(async {
                        let net = ms::Network::seeded(0x5EED_0002);
                        let tap = net.tap();
                        let a = ms::node::<Suite>(&net, 0x33, ms::addr(3, 4003));
                        let b = ms::node::<Suite>(&net, 0xB2, ms::addr(2, 4002));
                        ms::wrong_psk_refused(&tap, a, b, module_path!()).await;
                    })
                    .await;
                }
            );

            /// A node of each **other cipher** (same curve, hash, pattern)
            /// dials this suite's real address and static. Same curve, so
            /// both pre-DH gates pass: the Intro surfaces at 0 DH, every
            /// INIT is this suite's literal length, `read_identity()` is
            /// `IntroError::Malformed` at exactly 1 DH, and across the
            /// 90 s give-up the dial ends `TimedOut` after 15–20
            /// initiations, the responder sends nothing, still at 1 DH,
            /// and nothing installs (a dial back is `Ok`).
            ///
            /// Broken builds caught: a macro that ignores `$cipher`
            /// (`read_identity()` answers `Ok`); a suite-aware length gate
            /// or mac1 (no Intro); a per-arrival spend (the final 1 DH); a
            /// responder that answers (the silent tap).
            pub mod cipher_sibling_dies_at_probe {
                $(
                    #[tokio::test(start_paused = true)]
                    async fn $ao() {
                        $crate::matrix_support::probe_case::<
                            super::Suite,
                            $crate::$cm::$ao::$hm::$p::Suite,
                        >($crate::$cm::SHAPE, module_path!())
                        .await;
                    }
                )*
            }

            /// As `cipher_sibling_dies_at_probe`, from each **other hash**
            /// (all four). Broken build caught: a macro that ignores
            /// `$hash` — the gap mutation M2 measured in the pre-matrix
            /// suite.
            pub mod hash_sibling_dies_at_probe {
                $(
                    #[tokio::test(start_paused = true)]
                    async fn $ho() {
                        $crate::matrix_support::probe_case::<
                            super::Suite,
                            $crate::$cm::$am::$ho::$p::Suite,
                        >($crate::$cm::SHAPE, module_path!())
                        .await;
                    }
                )*
            }

            /// As `cipher_sibling_dies_at_probe`, from the **other
            /// pattern** over the same triple: an `IK` dialler against an
            /// `IKpsk1` responder and the reverse. Broken build caught: a
            /// macro that stamps the wrong pattern into hiss, so the two
            /// endpoints — which §2.2 says must be separate — interoperate.
            pub mod pattern_sibling_dies_at_probe {
                $(
                    #[tokio::test(start_paused = true)]
                    async fn $po() {
                        $crate::matrix_support::probe_case::<
                            super::Suite,
                            $crate::$cm::$am::$hm::$po::Suite,
                        >($crate::$cm::SHAPE, module_path!())
                        .await;
                    }
                )*
            }

            /// The **next curve**'s suite over the same cipher, hash and
            /// pattern dials this suite's real address with a **decoy**
            /// static of its own curve, across the whole give-up window.
            /// Dropped before any DH "at the length gate or at mac1"
            /// (§2.2) — and the decoy-keyed mac1 alone drops it, so this
            /// test checks only that **at least one** of the two pre-DH
            /// defences holds (measured: it survives either removed alone,
            /// mutants M6b and M6d, and fails only with both gone, M6c).
            /// The gate itself is `curve_sibling_dies_at_length_gate`. The
            /// dial ends `TimedOut` after 15–20 initiations at the
            /// sibling's literal length, each with a fresh ephemeral; the
            /// responder never queues an Intro, spends 0 DH and sends
            /// nothing; then a same-suite control node's Intro surfaces at
            /// 0 DH and its claimed static is read at 1 DH (the responder
            /// was listening and the counter is live).
            ///
            /// Broken builds caught: a cross-curve packet reaching the
            /// queue past both pre-DH defences; any DH on it; a reflector;
            /// a retransmission that reuses an ephemeral; the vacuous run
            /// (nothing arrived).
            pub mod curve_sibling_decoy_dropped_pre_dh {
                #[tokio::test(start_paused = true)]
                async fn $cnext() {
                    $crate::matrix_support::pre_dh_case::<
                        super::Suite,
                        $crate::$cnext::$am::$hm::$p::Suite,
                    >($crate::$cm::SHAPE, $crate::$cnext::SHAPE, module_path!())
                    .await;
                }
            }

            /// The **next curve**'s genuine INIT (same cipher, hash and
            /// pattern), its mac1 re-keyed over **this responder's real
            /// static** (§4.1, recomputed in the test) so mac1 passes, sent
            /// from a raw socket: only §3.1's exact length gate is left to
            /// drop it. No Intro within the patience window, 0 DH, the
            /// responder silent; then the same header padded to **this**
            /// suite's literal INIT length, mac1-keyed the same way, **is**
            /// queued at 0 DH and is the only thing queued (nothing was
            /// parked behind the drop). The curve INIT lengths are pairwise
            /// distinct (`PK` 65/97/133/32/56, INIT = 2·PK + 66), which the
            /// fixture asserts.
            ///
            /// Broken builds caught: an INIT length gate that is not exact
            /// (mutant M6b: only too-short packets dropped) or that checks
            /// another suite's length; the vacuous run (the control proves
            /// the raw path and this file's mac1 both reach the queue).
            pub mod curve_sibling_dies_at_length_gate {
                #[tokio::test(start_paused = true)]
                async fn $cnext() {
                    $crate::matrix_support::length_gate_case::<
                        super::Suite,
                        $crate::$cnext::$am::$hm::$p::Suite,
                    >($crate::$cm::SHAPE, $crate::$cnext::SHAPE, module_path!())
                    .await;
                }
            }
        }
    };
}

/// The shell tier for one curve: that curve's 20 combinations with every
/// test, plus the **next** curve's 20 suite types (no tests of their own)
/// as the curve-flip initiators.
///
/// **Build-time binding of file to curve.** `file!()` here names the file
/// that invoked this macro (the outermost invocation), so
/// `matrix_shell_p384.rs` invoking `matrix_shell_for!(p256)` — mutant M7c,
/// which before this check kept 120 green tests (measured at 80
/// combinations) while P-384's tier 2
/// silently vanished — fails to compile. The other half (every curve has
/// its file) is `shell_file_stamps_this_curve` in tier 1.
#[macro_export]
macro_rules! matrix_shell_for {
    ($c:ident) => {
        const _: () = assert!(
            $crate::matrix_support::ends_with(
                file!(),
                concat!("matrix_shell_", stringify!($c), ".rs")
            ),
            concat!(
                "matrix_shell_for!(",
                stringify!($c),
                ") must be invoked from tests/matrix_shell_",
                stringify!($c),
                ".rs"
            )
        );
        $crate::matrix_curve!($c => matrix_shell_with_next!());
    };
}

/// `s.ends_with(suffix)`, usable in a const assertion.
pub const fn ends_with(s: &str, suffix: &str) -> bool {
    let (s, x) = (s.as_bytes(), suffix.as_bytes());
    if x.len() > s.len() {
        return false;
    }
    let off = s.len() - x.len();
    let mut i = 0;
    while i < x.len() {
        if s[off + i] != x[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[macro_export]
macro_rules! matrix_shell_with_next {
    ([$cm:ident, $C:path, $cn:literal, $pk:literal, $sec1:literal, $cnext:ident]) => {
        $crate::matrix_curves!(shell; $cm);
        $crate::matrix_curves!(suites; $cnext);
    };
}

// ══════════════════════════════════════════════════════════════════════
// §2.3, written out — never read from the code under test
// ══════════════════════════════════════════════════════════════════════

/// §2.3: `TAG` = `AEAD_TAG_LEN` = 16, fixed for every suite (ruling 68).
pub const TAG: usize = 16;
/// §5.2: `MSG1_PAYLOAD_LEN` = 12.
pub const MSG1_PAYLOAD: usize = 12;
/// §3.2: the HandshakeInit header (type ‖ version ‖ sender index).
pub const INIT_HEADER: usize = 6;
/// §3.3: the HandshakeResp header (type ‖ version ‖ two indices).
pub const RESP_HEADER: usize = 10;
/// §4.4: mac1 is 16 bytes.
pub const MAC1: usize = 16;
/// §3.1: packet type byte of a HandshakeInit.
pub const PKT_INIT: u8 = 0x01;
/// §3.1: packet type byte of a HandshakeResp.
pub const PKT_RESP: u8 = 0x02;

/// §5.5 step 6: `HANDSHAKE_GIVEUP` = 90 s.
pub const GIVEUP: Duration = Duration::from_secs(90);
/// §16.5: `SHELL_LATENESS_BOUND` = 250 ms.
pub const SHELL_LATENESS_BOUND: Duration = Duration::from_millis(250);
/// How long a step that should be prompt may take, in virtual time.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// Stream payload each way in the establish story.
pub const PAYLOAD_LEN: usize = 8 << 10;

/// One curve's literal row: `PK` and whether it is SEC1.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub pk: usize,
    pub sec1: bool,
}

impl Shape {
    pub const fn msg1(self) -> usize {
        self.pk + (self.pk + TAG) + (MSG1_PAYLOAD + TAG)
    }
    pub const fn msg2(self) -> usize {
        self.pk + TAG
    }
    pub const fn init(self) -> usize {
        INIT_HEADER + self.msg1() + MAC1
    }
    pub const fn resp(self) -> usize {
        RESP_HEADER + self.msg2() + MAC1
    }
}

// The reference row is the wire pin (CLAUDE.md: `IK_MSG1_LEN` 174,
// `IK_MSG2_LEN` 81, `INIT_PACKET_LEN` 196, `RESP_PACKET_LEN` 107). The
// formulas above must reproduce it from `PK` = 65 alone, or this file's
// arithmetic — not the code — is wrong.
const _: () = {
    let p256 = Shape { pk: 65, sec1: true };
    assert!(p256.msg1() == 174);
    assert!(p256.msg2() == 81);
    assert!(p256.init() == 196);
    assert!(p256.resp() == 107);
};

// ══════════════════════════════════════════════════════════════════════
// Per-suite pre-shared key
// ══════════════════════════════════════════════════════════════════════

/// The pairing key every `IKpsk1` combination dials and authenticates
/// with.
pub fn the_psk() -> Psk {
    Psk::from_bytes([0x5A; 32])
}

/// A key that is not [`the_psk`].
pub fn wrong_psk() -> Psk {
    Psk::from_bytes([0xA5; 32])
}

/// A generated suite, and the pre-shared key its pattern dials with (`()`
/// on `IK`). Implemented by `matrix_stamp!` for every stamped suite, so
/// one generic body serves both patterns through `connect_with` /
/// `authenticate_with` (on an `IK` suite `connect` and `authenticate` are
/// exactly these calls with `()`).
pub trait Keyed:
    Handshake<
        Curve: SoftwareCurve,
        ClaimedStatic = <<Self as slither::packet::Channel>::Curve as hiss::curve::Curve>::PublicKey,
        ClaimedPayload = [u8; MSG1_PAYLOAD],
        ResponderEnd = <Self as Handshake>::Transport,
    >
    + slither::packet::HandshakeSteps<slither::identity::SoftwareProvider>
    + slither::packet::HandshakeSteps<
        slither::testutil::CountingProvider<slither::identity::SoftwareProvider>,
    > + 'static
{
    fn psk() -> Self::Psk;
}

// ══════════════════════════════════════════════════════════════════════
// Tier 1 — Noise level, through the public `packet::Handshake` trait
// ══════════════════════════════════════════════════════════════════════

/// Name, §2.3 sizes and the suite's associated types, every expectation a
/// literal or a formula above, or the table's own type for this row.
///
/// `C`, `A`, `H` are the table's curve, cipher and hash types. The type
/// check pins what `Channel` *reports* (`S::Curve`, `S::Cipher`,
/// `S::Hash`) against what the row stamped: without it a `__channel_impl`
/// whose associated types lie (mutant M5b: `type Hash = Blake2b; type
/// Cipher = ChaChaPoly;` with machine, name and sizes untouched) kept every
/// matrix test green, because nothing in `src/` reads them today.
pub fn pins<S, C, A, H>(name: &str, w: Shape)
where
    S: Channel,
    S::Curve: 'static,
    S::Cipher: 'static,
    S::Hash: 'static,
    C: 'static,
    A: 'static,
    H: 'static,
{
    use std::any::{TypeId, type_name};
    assert!(
        TypeId::of::<S::Curve>() == TypeId::of::<C>(),
        "Channel::Curve is {}, the table's row is {}",
        type_name::<S::Curve>(),
        type_name::<C>()
    );
    assert!(
        TypeId::of::<S::Cipher>() == TypeId::of::<A>(),
        "Channel::Cipher is {}, the table's row is {}",
        type_name::<S::Cipher>(),
        type_name::<A>()
    );
    assert!(
        TypeId::of::<S::Hash>() == TypeId::of::<H>(),
        "Channel::Hash is {}, the table's row is {}",
        type_name::<S::Hash>(),
        type_name::<H>()
    );
    assert_eq!(S::PROTOCOL_NAME, name, "the Noise protocol name");
    assert_eq!(S::STATIC_PUBLIC_LEN, w.pk, "§2.3/§2.4 PK");
    assert_eq!(S::AEAD_TAG_LEN, TAG, "§2.3 TAG is 16 for every suite");
    assert_eq!(S::MSG1_LEN, w.msg1(), "§2.3 MSG1_LEN");
    assert_eq!(S::MSG2_LEN, w.msg2(), "§2.3 MSG2_LEN");
    assert_eq!(S::INIT_PACKET_LEN, w.init(), "§2.3 INIT_PACKET_LEN");
    assert_eq!(S::RESP_PACKET_LEN, w.resp(), "§2.3 RESP_PACKET_LEN");
}

/// The responder's static and the initiator's, and their DH counters.
const NOISE_I_SEED: [u8; 32] = [0xA1; 32];
const NOISE_R_SEED: [u8; 32] = [0xB2; 32];

/// `hiss_id` is hiss's own `session_id` accessor on this suite's seal,
/// written in the concrete arm of `matrix_case!` because
/// `Handshake::Seal` is an unbounded associated type: the generic body can
/// only reach the id through slither's `Handshake::session_id`, the very
/// function under test.
pub fn noise_positive<S: Keyed>(
    w: Shape,
    hashlen: usize,
    hiss_id: fn(&S::Seal) -> hiss::noise::SessionId,
) {
    let i = CountingIdentity::<S>::seeded(NOISE_I_SEED);
    let r = CountingIdentity::<S>::seeded(NOISE_R_SEED);
    let (idh, rdh) = (i.counter(), r.counter());
    assert_ne!(
        i.public_static().as_ref(),
        r.public_static().as_ref(),
        "fixture: two seeds, two statics"
    );
    assert_eq!(i.public_static().as_ref().len(), w.pk, "§2.4 PK");
    if w.sec1 {
        assert_eq!(i.public_static().as_ref()[0], 0x04, "§2.4 SEC1");
    }
    let prologue: &[u8] = slither::constants::PROLOGUE;
    let psk = S::psk();

    let (pi, ki) = i.open().expect("open initiator");
    let (pr, kr) = r.open().expect("open responder");
    let st = S::initiator(pi, prologue, r.public_static().clone());
    let (m1, sent) = S::write_msg1(st, ki, &psk, &[7u8; MSG1_PAYLOAD]).expect("write_msg1");
    assert_eq!(m1.len(), w.msg1(), "§2.3 MSG1_LEN measured");
    assert_eq!(idh.get(), 2, "msg1 costs the initiator es + ss");
    assert_ne!(
        &m1[..w.pk],
        i.public_static().as_ref(),
        "msg1's ephemeral is not the static"
    );

    let rs = S::responder(pr, prologue, kr).expect("responder");
    let (claimed, mid) = S::read_msg1_intro(rs, &m1).expect("read_msg1_intro");
    assert_eq!(rdh.get(), 1, "§6.1 stage 1 is one `es`");
    assert_eq!(
        claimed.as_ref(),
        i.public_static().as_ref(),
        "the claimed static is the initiator's"
    );
    let (payload, rr) = S::complete(mid, &psk).expect("complete");
    assert_eq!(rdh.get(), 2, "§6.1 stage 2 adds `ss`");
    assert_eq!(payload, [7u8; MSG1_PAYLOAD], "msg1's payload");
    let (m2, tr) = S::write_msg2(rr).expect("write_msg2");
    assert_eq!(rdh.get(), 4, "§6.1 stage 3 adds `ee` + `se`");
    assert_eq!(m2.len(), w.msg2(), "§2.3 MSG2_LEN measured");
    assert_ne!(&m2[..w.pk], &m1[..w.pk], "the two ephemerals differ");
    let ti = S::read_msg2(sent, &m2).expect("read_msg2");
    assert_eq!(idh.get(), 4, "the initiator pays es, ss, ee, se");

    let epoch = core::num::NonZeroU64::new(1 << 20).expect("nonzero");
    let (mut si, mut oi) = S::into_datagram(ti, epoch);
    let (mut sr, mut or) = S::into_datagram(tr, epoch);
    // slither's `Handshake::session_id` must return hiss's own accessor's
    // value — which hiss documents as the final handshake hash `h` — not
    // merely a fresh, agreed value of the right length (mutant M9: hiss's
    // id with one bit flipped passed agreement, length and the second
    // session below). Its length is HASHLEN of the hash the machine really
    // runs, whatever the name.
    let (id_i, id_r) = (S::session_id(&si).clone(), S::session_id(&sr).clone());
    assert_eq!(id_i, id_r, "both halves derive one session id");
    assert_eq!(
        id_i,
        hiss_id(&si),
        "slither's session id is hiss's `session_id` on the same seal (mutant M9)"
    );
    assert_eq!(
        id_i.as_ref().len(),
        hashlen,
        "the session id is the row's HASHLEN bytes long"
    );
    let (mut ct, mut pt) = ([0u8; 64], [0u8; 64]);
    let (c, n) = S::seal(&mut si, b"ad", b"hello", &mut ct).expect("seal i->r");
    assert_eq!(n, 5 + TAG, "plaintext plus a 16-byte tag");
    let m = S::open(&mut or, c, b"ad", &ct[..n], &mut pt).expect("open i->r");
    assert_eq!(&pt[..m], b"hello");
    let (c, n) = S::seal(&mut sr, b"ad", b"world", &mut ct).expect("seal r->i");
    assert_eq!(n, 5 + TAG, "plaintext plus a 16-byte tag");
    let m = S::open(&mut oi, c, b"ad", &ct[..n], &mut pt).expect("open r->i");
    assert_eq!(&pt[..m], b"world");

    // Agreement and length do not pin a per-session value: a constant id of
    // the right length passes both (measured when SHA-384 joined the
    // matrix: a `session_id` returning 48 zero bytes on every SHA-384 suite
    // passed the whole test suite). The hiss-accessor equality above
    // already separates that constant; this second half is ruling 89's
    // (`spec_shell.rs`, reference suite only until now), kept as its own
    // pin: a second session between the same two statics, on fresh
    // ephemerals, agrees with itself and **differs** from the first. Its
    // pair alone does not pin the *value* — a fresh, agreed id that is not
    // hiss's passes it (mutant M9); the equality above is what does.
    let (id2_i, id2_r) = noise_second_session_ids::<S>(&i, &r, &psk, &m1[..w.pk]);
    assert_eq!(id2_i, id2_r, "the second session's halves agree too");
    assert_ne!(
        id_i, id2_i,
        "ruling 89: a different session must give a different session id — a constant \
         (or default) id of the right length passes agreement and length, and fails here"
    );
}

/// A second, complete handshake between the identities `noise_positive`
/// already used, returning both halves' session ids. Each `open()` draws a
/// fresh sub-seed from the identity's own RNG, so the ephemerals are new;
/// `first_e` is the first session's msg1 ephemeral, checked against this
/// one so that a fixture replaying the first session cannot pass for an
/// implementation returning a constant id.
fn noise_second_session_ids<S: Keyed>(
    i: &CountingIdentity<S>,
    r: &CountingIdentity<S>,
    psk: &S::Psk,
    first_e: &[u8],
) -> (hiss::noise::SessionId, hiss::noise::SessionId) {
    let prologue: &[u8] = slither::constants::PROLOGUE;
    let (pi, ki) = i.open().expect("open initiator, second session");
    let (pr, kr) = r.open().expect("open responder, second session");
    let st = S::initiator(pi, prologue, r.public_static().clone());
    let (m1, sent) = S::write_msg1(st, ki, psk, &[7u8; MSG1_PAYLOAD]).expect("write_msg1");
    assert_ne!(
        &m1[..first_e.len()],
        first_e,
        "fixture: the second session's ephemeral is fresh"
    );
    let rs = S::responder(pr, prologue, kr).expect("responder");
    let (_claimed, mid) = S::read_msg1_intro(rs, &m1).expect("read_msg1_intro");
    let (_payload, rr) = S::complete(mid, psk).expect("complete");
    let (m2, tr) = S::write_msg2(rr).expect("write_msg2");
    let ti = S::read_msg2(sent, &m2).expect("read_msg2");
    let epoch = core::num::NonZeroU64::new(1 << 20).expect("nonzero");
    let (si, _) = S::into_datagram(ti, epoch);
    let (sr, _) = S::into_datagram(tr, epoch);
    (S::session_id(&si).clone(), S::session_id(&sr).clone())
}

pub fn noise_wrong_psk<S: Keyed<Psk = Psk>>() {
    let i = CountingIdentity::<S>::seeded(NOISE_I_SEED);
    let r = CountingIdentity::<S>::seeded(NOISE_R_SEED);
    let rdh = r.counter();
    let prologue: &[u8] = slither::constants::PROLOGUE;
    let (pi, ki) = i.open().expect("open initiator");
    let (pr, kr) = r.open().expect("open responder");
    let st = S::initiator(pi, prologue, r.public_static().clone());
    let (m1, _sent) =
        S::write_msg1(st, ki, &wrong_psk(), &[7u8; MSG1_PAYLOAD]).expect("write_msg1");
    let rs = S::responder(pr, prologue, kr).expect("responder");
    let (claimed, mid) = S::read_msg1_intro(rs, &m1)
        .expect("the psk token sits after `s`: the claimed static still reads");
    assert_eq!(rdh.get(), 1, "one `es`");
    assert_eq!(claimed.as_ref(), i.public_static().as_ref());
    assert!(
        S::complete(mid, &the_psk()).is_err(),
        "a different pre-shared key must not complete"
    );
    assert_eq!(rdh.get(), 2, "the refusal costs exactly es + ss");
}

/// A same-curve sibling `O`'s msg1, aimed at `S`'s static, read by `S`.
pub fn noise_sibling_rejected<S, O>(w: Shape)
where
    S: Keyed,
    O: Keyed + Handshake<Curve = S::Curve>,
{
    let i = CountingIdentity::<O>::seeded(NOISE_I_SEED);
    let r = CountingIdentity::<S>::seeded(NOISE_R_SEED);
    let rdh = r.counter();
    let prologue: &[u8] = slither::constants::PROLOGUE;
    let (pi, ki) = i.open().expect("open sibling initiator");
    let (pr, kr) = r.open().expect("open responder");
    let st = O::initiator(pi, prologue, r.public_static().clone());
    let (m1, _sent) = O::write_msg1(st, ki, &O::psk(), &[7u8; MSG1_PAYLOAD]).expect("write_msg1");
    assert_eq!(
        m1.len(),
        w.msg1(),
        "§2.3: a same-curve sibling's msg1 has this suite's literal length"
    );
    let rs = S::responder(pr, prologue, kr).expect("responder");
    assert_eq!(rdh.get(), 0, "fixture: nothing spent before the read");
    assert!(
        S::read_msg1_intro(rs, &m1).is_err(),
        "§2.2: a same-curve sibling's msg1 must die at the first AEAD open; it was read"
    );
    assert_eq!(rdh.get(), 1, "§2.2/§6.9: the probe costs exactly its `es`");
}

// ══════════════════════════════════════════════════════════════════════
// Tier 2 — the shell on the paused clock
// ══════════════════════════════════════════════════════════════════════

pub fn addr(host: u8, port: u16) -> SocketAddr {
    format!("10.0.{host}.1:{port}")
        .parse()
        .expect("literal addr")
}

/// Every datagram of packet type `ty` the fabric carried (§3.1: byte 0).
pub fn packets_of(tap: &Tap, ty: u8) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.bytes.first().copied() == Some(ty))
        .collect()
}

/// Everything the fabric carried from `from`.
pub fn sent_by(tap: &Tap, from: SocketAddr) -> Vec<Spied> {
    tap.snapshot()
        .into_iter()
        .filter(|s| s.src == from)
        .collect()
}

/// A deterministic, non-constant payload.
pub fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// One `CountingIdentity<S>` endpoint. Must run inside a `LocalSet`.
pub struct Node<S: Keyed> {
    pub ep: Endpoint<CountingIdentity<S>>,
    pub dhs: DhCounter,
    pub pk: PublicKeyFor<S>,
    pub addr: SocketAddr,
}

pub fn node<S: Keyed>(net: &Network, seed: u8, addr: SocketAddr) -> Node<S> {
    let id = CountingIdentity::<S>::seeded([seed; 32]);
    let dhs = id.counter();
    let pk = Identity::public_static(&id).clone();
    let ep = Endpoint::builder()
        .identity(id)
        .wire(net.wire(addr))
        .config(Config::new())
        .rng_seed([seed ^ 0xFF; 32])
        .build();
    Node { ep, dhs, pk, addr }
}

async fn write_all<S: Handshake>(tx: &mut SendStream<S>, buf: &[u8], what: &str) {
    let mut done = 0usize;
    while done < buf.len() {
        let n = tokio::time::timeout(PATIENCE, tx.write(&buf[done..]))
            .await
            .unwrap_or_else(|_| panic!("{what}: write pending after {PATIENCE:?} at {done}"))
            .unwrap_or_else(|e| panic!("{what}: write failed with {e:?}"));
        assert!(n >= 1, "{what}: a blocked write is Pending, never Ok(0)");
        done += n;
    }
}

async fn read_exact_eq<S: Handshake>(rx: &mut RecvStream<S>, want: &[u8], what: &str) {
    let mut got: Vec<u8> = Vec::with_capacity(want.len());
    let mut buf = [0u8; 1024];
    while got.len() < want.len() {
        let n = tokio::time::timeout(PATIENCE, rx.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{what}: read pending with {}/{}", got.len(), want.len()))
            .unwrap_or_else(|e| panic!("{what}: read failed with {e:?}"))
            .unwrap_or_else(|| panic!("{what}: finished at {}/{}", got.len(), want.len()));
        assert!(
            n >= 1,
            "{what}: a blocked read is Pending, never Ok(Some(0))"
        );
        got.extend_from_slice(&buf[..n]);
    }
    assert!(
        got == want,
        "{what}: the bytes did not survive the round trip"
    );
}

/// Establish, price the ladder, measure the wire, carry traffic.
pub async fn establish_and_carry<S: Keyed>(
    tap: &Tap,
    a: Node<S>,
    b: Node<S>,
    w: Shape,
    hashlen: usize,
    label: &str,
) {
    assert_eq!(a.pk.as_ref().len(), w.pk, "{label}: §2.4 canonical length");
    if w.sec1 {
        assert_eq!(a.pk.as_ref()[0], 0x04, "{label}: §2.4 SEC1 uncompressed");
    }
    assert_ne!(
        a.pk.as_ref(),
        b.pk.as_ref(),
        "{label}: fixture: two statics"
    );

    // Every step that can wait on a packet (or on the driver) is bounded in
    // virtual time and names itself. Unbounded, a responder that never sees
    // the INIT leaves the paused clock with no timer once the dial gives
    // up, and the test hangs instead of failing (mutants M4b and M6a: an
    // INIT length off by one on one curve; the reference length for every
    // suite).
    let dial =
        a.ep.connect_with(b.addr, b.pk.clone(), S::psk())
            .expect("connect on a NONE static is Ok");
    let dial = async {
        tokio::time::timeout(PATIENCE, dial)
            .await
            .unwrap_or_else(|_| {
                panic!("{label}: the dial did not complete within {PATIENCE:?} on a clean fabric")
            })
    };
    let ladder = async {
        let intro = tokio::time::timeout(PATIENCE, b.ep.accept())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{label}: accept(): no Intro within {PATIENCE:?} — the responder never \
                     queued this suite's own INIT (length gate, mac1, or the wire)"
                )
            })
            .expect("accept() yields an Intro");
        assert_eq!(intro.source(), a.addr, "{label}: not this dial's Intro");
        assert_eq!(b.dhs.get(), 0, "{label}: §6.1 stage 0 is 0 DH");
        let claimed = tokio::time::timeout(PATIENCE, intro.read_identity())
            .await
            .unwrap_or_else(|_| panic!("{label}: read_identity() pending after {PATIENCE:?}"))
            .expect("§6.1: a genuine msg1 is readable");
        assert_eq!(b.dhs.get(), 1, "{label}: §6.1 read_identity() is one `es`");
        assert!(
            claimed.claimed_static().as_ref() == a.pk.as_ref(),
            "{label}: the claimed static is the dialler's"
        );
        let proven = tokio::time::timeout(PATIENCE, claimed.authenticate_with(S::psk()))
            .await
            .unwrap_or_else(|_| panic!("{label}: authenticate_with() pending after {PATIENCE:?}"))
            .expect("§6.1: authenticate on a genuine msg1");
        assert_eq!(b.dhs.get(), 2, "{label}: §6.1 authenticate adds `ss`");
        let conn = tokio::time::timeout(PATIENCE, proven.accept())
            .await
            .unwrap_or_else(|_| panic!("{label}: proven.accept() pending after {PATIENCE:?}"))
            .expect("§6.2: accept()");
        assert_eq!(b.dhs.get(), 4, "{label}: §6.1 accept adds `ee` + `se`");
        conn
    };
    let (dialled, cb): (_, Connection<S>) = tokio::join!(dial, ladder);
    let ca = dialled.expect("the dial completed");
    assert_eq!(a.dhs.get(), 4, "{label}: the initiator pays es, ss, ee, se");
    assert!(
        ca.remote_static().as_ref() == b.pk.as_ref(),
        "{label}: a's peer"
    );
    assert!(
        cb.remote_static().as_ref() == a.pk.as_ref(),
        "{label}: b's peer"
    );
    // Agreement and length only: a constant id passes both, and so does any
    // agreed id of the right length that is not hiss's. The "equals hiss's
    // accessor" and "a second session differs" halves are pinned per row in
    // tier 1 (`noise_positive`), where the suite's `Handshake::session_id`
    // is called directly; the shell's generic accessor over it is ruling
    // 89's test in `spec_shell.rs`.
    let (sid_a, sid_b) = (ca.session_id(), cb.session_id());
    assert_eq!(sid_a, sid_b, "{label}: both ends derive one session id");
    assert_eq!(
        sid_a.as_ref().len(),
        hashlen,
        "{label}: the session id is the row's HASHLEN bytes long"
    );

    let inits = packets_of(tap, PKT_INIT);
    let resps = packets_of(tap, PKT_RESP);
    assert_eq!(inits.len(), 1, "{label}: one initiation on a clean fabric");
    assert_eq!(resps.len(), 1, "{label}: one HandshakeResp");
    assert_eq!(
        inits[0].bytes.len(),
        w.init(),
        "{label}: §2.3 INIT on the wire"
    );
    assert_eq!(
        resps[0].bytes.len(),
        w.resp(),
        "{label}: §2.3 RESP on the wire"
    );
    if w.sec1 {
        assert_eq!(inits[0].bytes[INIT_HEADER], 0x04, "{label}: msg1 e is SEC1");
        assert_eq!(resps[0].bytes[RESP_HEADER], 0x04, "{label}: msg2 e is SEC1");
    }
    let e_i = &inits[0].bytes[INIT_HEADER..INIT_HEADER + w.pk];
    let e_r = &resps[0].bytes[RESP_HEADER..RESP_HEADER + w.pk];
    assert_ne!(
        e_i,
        a.pk.as_ref(),
        "{label}: the ephemeral is not the static"
    );
    assert_ne!(e_i, e_r, "{label}: the two ephemerals differ");

    let (mut tx_a, mut rx_a) = tokio::time::timeout(PATIENCE, ca.open_bi())
        .await
        .expect("open_bi resolved")
        .expect("open_bi")
        .split();
    let up = payload(PAYLOAD_LEN);
    write_all(&mut tx_a, &up, label).await;
    let (mut tx_b, mut rx_b) = tokio::time::timeout(PATIENCE, cb.accept_bi())
        .await
        .expect("accept_bi resolved")
        .expect("accept_bi")
        .split();
    read_exact_eq(&mut rx_b, &up, label).await;
    let down: Vec<u8> = up.iter().rev().copied().collect();
    write_all(&mut tx_b, &down, label).await;
    read_exact_eq(&mut rx_a, &down, label).await;

    ca.send_datagram(b"matrix a->b").expect("send_datagram");
    let got = tokio::time::timeout(PATIENCE, cb.recv_datagram())
        .await
        .expect("recv_datagram resolved")
        .expect("recv_datagram");
    assert_eq!(got, b"matrix a->b".to_vec(), "{label}: datagram a->b");
    cb.send_datagram(b"matrix b->a").expect("send_datagram");
    let got = tokio::time::timeout(PATIENCE, ca.recv_datagram())
        .await
        .expect("recv_datagram resolved")
        .expect("recv_datagram");
    assert_eq!(got, b"matrix b->a".to_vec(), "{label}: datagram b->a");
    assert!(
        ca.is_established() && cb.is_established(),
        "{label}: still established after carrying traffic"
    );
}

/// `IKpsk1`: a dialler with a different key is refused at 2 DH, silently.
pub async fn wrong_psk_refused<S: Keyed<Psk = Psk>>(
    tap: &Tap,
    a: Node<S>,
    b: Node<S>,
    label: &str,
) {
    let _dial =
        a.ep.connect_with(b.addr, b.pk.clone(), wrong_psk())
            .expect("connect_with is Ok");
    let intro = tokio::time::timeout(PATIENCE, b.ep.accept())
        .await
        .expect("the Intro surfaces")
        .expect("accept() yields an Intro");
    assert_eq!(b.dhs.get(), 0, "{label}: stage 0 is 0 DH");
    let claimed = tokio::time::timeout(PATIENCE, intro.read_identity())
        .await
        .unwrap_or_else(|_| panic!("{label}: read_identity() pending after {PATIENCE:?}"))
        .expect("the psk token sits after `s`: the claimed static reads");
    assert_eq!(b.dhs.get(), 1, "{label}: one `es`");
    assert!(claimed.claimed_static().as_ref() == a.pk.as_ref());
    let verdict = tokio::time::timeout(PATIENCE, claimed.authenticate_with(the_psk()))
        .await
        .unwrap_or_else(|_| panic!("{label}: authenticate_with() pending after {PATIENCE:?}"));
    assert!(
        matches!(verdict, Err(AuthError::HandshakeFailed)),
        "{label}: a different pre-shared key is HandshakeFailed; got {:?}",
        verdict.as_ref().map(|_| "Ok(proven)")
    );
    assert_eq!(b.dhs.get(), 2, "{label}: the refusal costs es + ss");
    settle().await;
    assert!(
        packets_of(tap, PKT_RESP).is_empty(),
        "{label}: no HandshakeResp for a refused key"
    );
    assert!(
        sent_by(tap, b.addr).is_empty(),
        "{label}: the responder is silent"
    );
}

/// Same curve, exactly one other component: dies at msg1's first AEAD
/// open on the staged ladder, `Malformed` at exactly 1 DH, silently, and
/// nothing installs across the whole give-up window.
pub async fn probe_case<S, O>(w: Shape, label: &str)
where
    S: Keyed,
    O: Keyed + Handshake<Curve = S::Curve>,
{
    local(async {
        let net = Network::seeded(0x5EED_0003);
        let tap = net.tap();
        let o = node::<O>(&net, 0xA6, addr(1, 4101));
        let s = node::<S>(&net, 0xC6, addr(2, 4102));

        let dialling =
            o.ep.connect_with(s.addr, s.pk.clone(), O::psk())
                .expect("connect_with is Ok");
        settle().await;

        let intro = tokio::time::timeout(PATIENCE, s.ep.accept())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{label}: §2.2: a same-curve sibling's initiation passes the length \
                     gate and mac1 and must reach the staged queue"
                )
            })
            .expect("accept() yields an Intro");
        assert_eq!(intro.source(), o.addr, "{label}: the sibling's Intro");
        let inits = packets_of(&tap, PKT_INIT);
        assert!(
            !inits.is_empty(),
            "{label}: fixture: no initiation on the fabric"
        );
        for init in &inits {
            assert_eq!(
                init.bytes.len(),
                w.init(),
                "{label}: §2.3 the same literal INIT"
            );
        }
        assert_eq!(s.dhs.get(), 0, "{label}: §6.9 an unprobed Intro is 0 DH");

        let verdict = tokio::time::timeout(PATIENCE, intro.read_identity())
            .await
            .expect("read_identity resolved")
            .map_err(|e| e.into_error());
        assert!(
            matches!(verdict, Err(IntroError::Malformed)),
            "{label}: §2.2: a same-curve sibling's msg1 dies at the first AEAD open, \
             reported Malformed; got {:?}",
            verdict.as_ref().map(|_| "Ok(claimed)")
        );
        assert_eq!(
            s.dhs.get(),
            1,
            "{label}: §6.9 the probe costs exactly its `es`"
        );

        let outcome = tokio::time::timeout(GIVEUP + SHELL_LATENESS_BOUND, dialling)
            .await
            .unwrap_or_else(|_| panic!("{label}: the dial outlived HANDSHAKE_GIVEUP"));
        assert!(
            matches!(outcome, Err(ConnectError::TimedOut)),
            "{label}: §5.5 step 6: a mismatched-suite dial gives up TimedOut; got {outcome:?}"
        );
        let ladder = packets_of(&tap, PKT_INIT).len();
        assert!(
            (15..=20).contains(&ladder),
            "{label}: fixture: 15-20 initiations across HANDSHAKE_GIVEUP; observed {ladder}"
        );
        assert!(
            sent_by(&tap, s.addr).is_empty(),
            "{label}: §2.2 a mismatched-suite packet dies silently"
        );
        assert_eq!(
            s.dhs.get(),
            1,
            "{label}: §6.9 one probe, one `es` — {ladder} arrivals"
        );
        let back = s.ep.connect_with(o.addr, o.pk.clone(), S::psk());
        assert!(
            back.is_ok(),
            "{label}: §2.2 nothing installs — {:?}",
            back.err()
        );
    })
    .await;
}

/// Different curve, dialled at a decoy static: dropped pre-DH by the length
/// gate **or** mac1 (this cannot tell which — see [`length_gate_case`]),
/// then a positive control over the responder's own suite.
pub async fn pre_dh_case<S, O>(s_shape: Shape, o_shape: Shape, label: &str)
where
    S: Keyed,
    O: Keyed,
{
    assert_ne!(
        s_shape.init(),
        o_shape.init(),
        "{label}: fixture: the curves' INIT lengths must differ"
    );
    local(async {
        let net = Network::seeded(0x5EED_0004);
        let tap = net.tap();
        let o = node::<O>(&net, 0xA4, addr(1, 4001));
        let decoy = Identity::public_static(&CountingIdentity::<O>::seeded([0xDE; 32])).clone();
        let s = node::<S>(&net, 0xB4, addr(2, 4002));
        let control = node::<S>(&net, 0xC4, addr(3, 4003));

        let dialling =
            o.ep.connect_with(s.addr, decoy, O::psk())
                .expect("connect_with is Ok");
        let outcome = tokio::select! {
            biased;
            intro = s.ep.accept() => panic!(
                "{label}: §2.2: the responder queued a cross-curve initiation (from {:?})",
                intro.map(|i| i.source())
            ),
            r = tokio::time::timeout(GIVEUP + SHELL_LATENESS_BOUND, dialling) => r
                .unwrap_or_else(|_| panic!("{label}: the dial outlived HANDSHAKE_GIVEUP")),
        };
        assert!(
            matches!(outcome, Err(ConnectError::TimedOut)),
            "{label}: §5.5 step 6: a cross-curve dial gives up TimedOut; got {outcome:?}"
        );
        let inits: Vec<Spied> = packets_of(&tap, PKT_INIT)
            .into_iter()
            .filter(|p| p.src == o.addr)
            .collect();
        assert!(
            (15..=20).contains(&inits.len()),
            "{label}: fixture: 15-20 initiations across HANDSHAKE_GIVEUP; observed {}",
            inits.len()
        );
        let mut ephemerals = HashSet::new();
        for (n, init) in inits.iter().enumerate() {
            assert_eq!(init.dst, s.addr, "{label}: initiation {n} aimed elsewhere");
            assert_eq!(
                init.bytes.len(),
                o_shape.init(),
                "{label}: initiation {n}: §2.3 the sibling curve's literal INIT"
            );
            assert!(
                ephemerals.insert(init.bytes[INIT_HEADER..INIT_HEADER + o_shape.pk].to_vec()),
                "{label}: initiation {n} reused an ephemeral (§5.5)"
            );
        }
        assert!(
            sent_by(&tap, s.addr).is_empty(),
            "{label}: §2.2 a cross-curve packet dies silently"
        );
        assert_eq!(
            s.dhs.get(),
            0,
            "{label}: §2.2 a cross-curve initiation is 0 DH"
        );

        // Positive control: the responder was listening, its counter is live.
        let _control = control
            .ep
            .connect_with(s.addr, s.pk.clone(), S::psk())
            .expect("connect_with is Ok");
        let intro = tokio::time::timeout(PATIENCE, s.ep.accept())
            .await
            .unwrap_or_else(|_| panic!("{label}: positive control: no same-suite Intro"))
            .expect("accept() yields an Intro");
        assert_eq!(intro.source(), control.addr, "{label}: the control's Intro");
        assert_eq!(s.dhs.get(), 0, "{label}: positive control: stage 0 is 0 DH");
        let claimed = tokio::time::timeout(PATIENCE, intro.read_identity())
            .await
            .unwrap_or_else(|_| {
                panic!("{label}: positive control: read_identity() pending after {PATIENCE:?}")
            })
            .expect("positive control: a same-suite msg1 reads");
        assert!(claimed.claimed_static().as_ref() == control.pk.as_ref());
        assert_eq!(s.dhs.get(), 1, "{label}: positive control: one `es`");
    })
    .await;
}

/// §4.1, computed here from the spec text rather than imported (the
/// technique of `spec_curves.rs`' `cross_curve_length_gate!`):
/// `key = BLAKE2b-256(b"slither mac1" ‖ recipient_static_canonical)`,
/// `mac1 = keyed-BLAKE2b-128(key, all packet bytes preceding the tag)`.
pub fn mac1(recipient_static: &[u8], preimage: &[u8]) -> [u8; MAC1] {
    use cryptoxide::hashing::blake2b::Blake2b;
    let key: [u8; 32] = Blake2b::<256>::new()
        .update(b"slither mac1")
        .update(recipient_static)
        .finalize();
    let mut tag = [0u8; MAC1];
    Blake2b::<128>::new_keyed(&key)
        .update(preimage)
        .finalize_at(&mut tag);
    tag
}

/// Re-key a handshake packet's trailing mac1 for `recipient_static`.
pub fn remac(mut packet: Vec<u8>, recipient_static: &[u8]) -> Vec<u8> {
    let n = packet.len();
    let tag = mac1(recipient_static, &packet[..n - MAC1]);
    packet[n - MAC1..].copy_from_slice(&tag);
    packet
}

/// Different curve, **mac1-valid for the responder**: only the exact INIT
/// length gate (§3.1) is left to drop it, at 0 DH, silently, with nothing
/// queued; then a positive control of the responder's own length, keyed
/// the same way and sent the same way, is queued at 0 DH.
///
/// Ordered steps, because the order is what isolates the gate:
///
/// 1. A real `O` endpoint dials `S`'s address (at a decoy `O`-curve static:
///    `S`'s real static is not expressible in `O`'s key type) and its first
///    HandshakeInit is captured off the tap, at `O`'s literal length.
/// 2. Those bytes, mac1 re-keyed over `S`'s **real** static, are sent from
///    a raw socket. `S` must queue nothing within [`PATIENCE`], spend 0 DH
///    and transmit nothing.
/// 3. Positive control (working rule 9): the same 6-byte header padded to
///    `S`'s literal INIT length and mac1-keyed the same way, from a second
///    raw socket, **is** queued at 0 DH — and is the only Intro queued.
///    Without it, step 2 passes for free on a raw path that never reaches
///    `S` or on a wrong mac1 in this file.
pub async fn length_gate_case<S, O>(s_shape: Shape, o_shape: Shape, label: &str)
where
    S: Keyed,
    O: Keyed,
{
    use slither::shell::wire::Wire;
    assert_ne!(
        s_shape.init(),
        o_shape.init(),
        "{label}: fixture: the curves' INIT lengths must differ"
    );
    local(async {
        let net = Network::seeded(0x5EED_0005);
        let tap = net.tap();
        let o = node::<O>(&net, 0xA5, addr(1, 4001));
        let decoy = Identity::public_static(&CountingIdentity::<O>::seeded([0xDE; 32])).clone();
        let s = node::<S>(&net, 0xB5, addr(2, 4002));
        let raw_addr = addr(5, 4005);
        let control_addr = addr(6, 4006);
        let raw = net.wire(raw_addr);
        let raw_control = net.wire(control_addr);

        // ── 1. a genuine next-curve initiation, aimed at S ─────────────
        let dial =
            o.ep.connect_with(s.addr, decoy, O::psk())
                .expect("connect_with is Ok");
        settle().await;
        let inits: Vec<Spied> = packets_of(&tap, PKT_INIT)
            .into_iter()
            .filter(|p| p.src == o.addr)
            .collect();
        assert!(
            !inits.is_empty(),
            "{label}: fixture: the sibling emitted no initiation"
        );
        assert_eq!(inits[0].dst, s.addr, "{label}: fixture: aimed elsewhere");
        assert_eq!(
            inits[0].bytes.len(),
            o_shape.init(),
            "{label}: §2.3 the sibling curve's literal INIT"
        );
        let sibling_init = inits[0].bytes.clone();
        drop(dial);
        settle().await;
        // The dial's own INIT died at the decoy-keyed mac1 (or the gate);
        // whichever, nothing may have reached S before the forged copy.
        assert_eq!(s.dhs.get(), 0, "{label}: fixture: S at 0 DH before step 2");

        // ── 2. the same bytes, mac1-valid for S's real static ──────────
        let forged = remac(sibling_init.clone(), s.pk.as_ref());
        raw.send_to(&forged, s.addr).await.expect("raw send");
        settle().await;
        let queued = tokio::time::timeout(PATIENCE, s.ep.accept()).await;
        assert!(
            queued.is_err(),
            "{label}: §2.2/§3.1: a {}-byte initiation, mac1-valid for this responder, \
             reached a responder whose INIT_PACKET_LEN is {} — the length gate is exact \
             for handshakes and must drop it before the queue (from {:?})",
            o_shape.init(),
            s_shape.init(),
            queued.ok().map(|r| r.map(|i| i.source()))
        );
        assert_eq!(
            s.dhs.get(),
            0,
            "{label}: §2.2/§6.1 a cross-curve initiation is 0 DH"
        );
        assert!(
            sent_by(&tap, s.addr).is_empty(),
            "{label}: §2.2 a mismatched-suite packet dies silently — the responder transmitted"
        );

        // ── 3. positive control: S's own length, same key, same path ───
        let mut control = vec![0u8; s_shape.init()];
        control[..INIT_HEADER].copy_from_slice(&sibling_init[..INIT_HEADER]);
        let control = remac(control, s.pk.as_ref());
        raw_control
            .send_to(&control, s.addr)
            .await
            .expect("raw send");
        let intro = tokio::time::timeout(PATIENCE, s.ep.accept())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{label}: positive control: a mac1-valid initiation of this suite's own \
                     length from a raw socket never reached the queue — step 2 measured nothing"
                )
            })
            .expect("accept queue open");
        assert_eq!(
            intro.source(),
            control_addr,
            "{label}: the first Intro queued must be the control's, not the forged sibling's"
        );
        assert_eq!(s.dhs.get(), 0, "{label}: §6.1 an Intro is 0 DH");
        let more = tokio::time::timeout(PATIENCE, s.ep.accept()).await;
        assert!(
            more.is_err(),
            "{label}: nothing else is parked behind the drop (from {:?})",
            more.ok().map(|r| r.map(|i| i.source()))
        );
        assert_eq!(s.dhs.get(), 0, "{label}: still 0 DH");
    })
    .await;
}
