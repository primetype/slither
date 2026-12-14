//! The seam between a first-contact suite and the rest of the crate
//! (`docs/spec/16-first-contact.md` FX-3(1), FX-10(1)): what the suite is
//! and is not, read from outside the crate and, for the bounds, from the
//! source of the step traits.
//!
//! Each test's comment names the specification item it checks and the
//! broken build it exists to turn red.

#![cfg(feature = "first-contact")]

use slither::first_contact::FirstContactSuite;
use slither::packet::Channel;

mod fx768 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem768, ChaChaPoly, Blake2s>; }
}
mod fx1024 {
    use slither::prelude::*;
    slither::first_contact_channel! { pub Fx<MlKem1024, AesGcm, Sha512>; }
}
mod ik768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod ikpsk768 {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<MlKem768, ChaChaPoly, Blake2s>; }
}
mod ik1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<MlKem1024, AesGcm, Sha512>; }
}
mod ikpsk1024 {
    use slither::prelude::*;
    slither::kem_channel_psk! { pub S<MlKem1024, AesGcm, Sha512>; }
}

// ═══════════════════════════════════════════════════════════════════════
// Distinct protocol names (FX-10(1))
// ═══════════════════════════════════════════════════════════════════════

/// FX-10(1): one static key may serve an ordinary KEM endpoint and a
/// first-contact endpoint at once because the protocol names differ, so no
/// handshake of one is valid for the other. On one parameter set, cipher
/// and hash, the pqIK, pqIKpsk1 and pqXXpsk1 names are three different
/// strings, and the pqXXpsk1 one is the literal FX-3(1) gives. Broken: a
/// first-contact suite that reuses an ordinary suite's name.
#[test]
fn a_first_contact_suite_and_an_ordinary_kem_suite_have_different_protocol_names() {
    let fx = <fx768::Fx as FirstContactSuite>::PROTOCOL_NAME;
    let ik = <ik768::S as Channel>::PROTOCOL_NAME;
    let ikpsk = <ikpsk768::S as Channel>::PROTOCOL_NAME;
    assert_eq!(fx, "Noise_pqXXpsk1_MLKEM768_ChaChaPoly_BLAKE2s");
    assert_eq!(ik, "Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2s");
    assert_eq!(ikpsk, "Noise_pqIKpsk1_MLKEM768_ChaChaPoly_BLAKE2s");
    assert_ne!(fx, ik);
    assert_ne!(fx, ikpsk);

    let fx = <fx1024::Fx as FirstContactSuite>::PROTOCOL_NAME;
    let ik = <ik1024::S as Channel>::PROTOCOL_NAME;
    let ikpsk = <ikpsk1024::S as Channel>::PROTOCOL_NAME;
    assert_eq!(fx, "Noise_pqXXpsk1_MLKEM1024_AESGCM_SHA512");
    assert_eq!(ik, "Noise_pqIK_MLKEM1024_AESGCM_SHA512");
    assert_eq!(ikpsk, "Noise_pqIKpsk1_MLKEM1024_AESGCM_SHA512");
    assert_ne!(fx, ik);
    assert_ne!(fx, ikpsk);
}

// ═══════════════════════════════════════════════════════════════════════
// Not an ordinary suite (FX-10(1))
// ═══════════════════════════════════════════════════════════════════════

/// Compiles only when `T` is not a `Channel`: for a `Channel` both impls
/// apply and the item is ambiguous.
trait AmbiguousIfChannel<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfChannel<()> for T {}
#[allow(dead_code)]
struct IsChannel;
impl<T: ?Sized + Channel> AmbiguousIfChannel<IsChannel> for T {}

/// FX-10(1): a first-contact suite is not a `Channel`, so it cannot be the
/// suite of an ordinary endpoint or of its identities; only the shared
/// static key ties the two. This compiles only while neither suite is a
/// `Channel`. Broken: a `Channel` (or `Handshake`) impl in the macro's
/// expansion, which would turn this file into a build failure.
#[test]
fn a_first_contact_suite_is_not_an_ordinary_channel() {
    let _ = <fx768::Fx as AmbiguousIfChannel<_>>::some_item;
    let _ = <fx1024::Fx as AmbiguousIfChannel<_>>::some_item;
}

/// The marker the macro declares is a plain value type, as an ordinary
/// suite's marker is: `Debug`, `Clone`, `Copy`, `Default`, `PartialEq`,
/// `Eq`. Broken: a marker missing one of these derives.
#[test]
fn the_suite_marker_is_a_plain_value_type() {
    fn plain<T: std::fmt::Debug + Clone + Copy + Default + PartialEq + Eq>() -> T {
        T::default()
    }
    let a: fx768::Fx = plain();
    let b: fx1024::Fx = plain();
    assert_eq!(a, plain::<fx768::Fx>());
    assert_eq!(b, plain::<fx1024::Fx>());
    assert!(!format!("{a:?}").is_empty());
}

// ═══════════════════════════════════════════════════════════════════════
// No Send or Sync on the step traits
// ═══════════════════════════════════════════════════════════════════════

const SUITE_SRC: &str = include_str!("../src/first_contact/suite.rs");

/// The source with every `//` comment removed, line by line.
fn code_line(line: &str) -> &str {
    match line.find("//") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// The code of the block from the line that starts (after indentation)
/// with `start` to the first later line that is `}` at the same
/// indentation, comments removed.
fn block_code(src: &str, start: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let from = lines
        .iter()
        .position(|l| l.trim_start().starts_with(start))
        .unwrap_or_else(|| panic!("src/first_contact/suite.rs: no line starts with {start:?}"));
    let indent = &lines[from][..lines[from].len() - lines[from].trim_start().len()];
    let closing = format!("{indent}}}");
    let to = lines[from..]
        .iter()
        .position(|l| l.trim_end() == closing)
        .map(|n| from + n)
        .unwrap_or_else(|| panic!("src/first_contact/suite.rs: no closing line for {start:?}"));
    lines[from..=to]
        .iter()
        .map(|l| code_line(l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whole-word occurrences of `word` in `hay`.
fn count_words(hay: &str, word: &str) -> usize {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    hay.match_indices(word)
        .filter(|&(at, _)| {
            let before = hay[..at].chars().next_back();
            let after = hay[at + word.len()..].chars().next();
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
        .count()
}

/// The two step traits name neither `Send` nor `Sync`: a provider that is
/// not `Send` (a hardware key's, or one holding an `Rc`) must be able to
/// drive them, and a bound on an associated type that no test instantiates
/// with a `!Send` type would still compile, so this fence is what catches
/// it. The anchors prove each block was found whole. Broken: a `Send` or
/// `Sync` bound on either trait or on one of its associated types.
#[test]
fn the_step_traits_name_neither_send_nor_sync() {
    for (start, anchors) in [
        (
            "pub trait FirstContactSuite",
            &["PROTOCOL_NAME", "MSG4_LEN"][..],
        ),
        (
            "pub trait FirstContactSteps",
            &[
                "fn initiator",
                "fn read_msg4",
                "fn responder",
                "fn write_msg4",
            ][..],
        ),
    ] {
        let block = block_code(SUITE_SRC, start);
        for anchor in anchors {
            assert!(
                block.contains(anchor),
                "the `{start}` block lacks `{anchor}`"
            );
        }
        assert_eq!(count_words(&block, "Send"), 0, "`{start}` names Send");
        assert_eq!(count_words(&block, "Sync"), 0, "`{start}` names Sync");
    }
}

/// The file exports exactly two macros: the suite macro and its hidden
/// implementation half. Broken: a third exported macro, which would add an
/// item to the crate root that nothing documents.
#[test]
fn the_suite_file_exports_exactly_two_macros() {
    let exported = SUITE_SRC
        .lines()
        .filter(|l| code_line(l).trim() == "#[macro_export]")
        .count();
    assert_eq!(exported, 2);
}

/// The fence helpers find what they look for and nothing else.
#[test]
fn the_fence_helpers_see_words_and_blocks() {
    assert_eq!(count_words("P: Send + Sync", "Send"), 1);
    assert_eq!(count_words("SendStream Sendable UnSend", "Send"), 0);
    let src = "pub trait A {\n    type X: Send; // Sync\n}\npub trait B {}\n";
    let block = block_code(src, "pub trait A");
    assert_eq!(count_words(&block, "Send"), 1);
    assert_eq!(count_words(&block, "Sync"), 0);
}
