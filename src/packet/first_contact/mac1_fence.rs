//! Source-text fences on the secret mac1 key (`FxMac1Key`, in
//! `src/packet/mac.rs`).
//!
//! Two of the key's requirements cannot be observed from safe Rust: that
//! the tag is compared in constant time (FX-6(5)), and that the key's bytes
//! are overwritten when it is dropped (FX-12(3)). A timing test is noise,
//! and reading memory after a drop needs `unsafe`. So these tests read the
//! code instead: each names the broken implementation it refuses, and each
//! passes only on the shape that meets the requirement.

/// The text of `src/packet/mac.rs` with every `//` comment removed, so that
/// a rationale in a comment can neither satisfy nor trip a fence.
fn mac_code() -> String {
    include_str!("../mac.rs")
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text from `start` (which must occur after `after`) up to the first
/// `end` that follows it.
fn block<'a>(code: &'a str, after: &str, start: &str, end: &str) -> &'a str {
    let base = code
        .find(after)
        .unwrap_or_else(|| panic!("mac.rs has no `{after}`"));
    let from = base
        + code[base..]
            .find(start)
            .unwrap_or_else(|| panic!("mac.rs has no `{start}` after `{after}`"));
    let len = code[from..]
        .find(end)
        .unwrap_or_else(|| panic!("mac.rs: `{start}` is not closed by `{end}`"));
    &code[from..from + len]
}

/// FX-6(5): the secret key's tag is compared with no early exit. The body
/// of `FxMac1Key::verify` has exactly one `return` (the length check, whose
/// operand is public), folds with `|=`, passes the folded byte through
/// `black_box`, and its only `==` is the test of that byte. Broken: a loop
/// that returns `false` at the first differing byte, or a slice `==`
/// between the expected tag and the candidate.
#[test]
fn the_secret_tag_is_compared_without_early_exit() {
    let code = mac_code();
    let verify = block(&code, "impl FxMac1Key {", "fn verify(", "\n    }\n");

    assert_eq!(
        verify.matches("return").count(),
        1,
        "FxMac1Key::verify returns early somewhere other than its length check:\n{verify}"
    );
    assert!(
        verify.contains("if candidate.len() != constants::MAC1_LEN {\n            return false;"),
        "FxMac1Key::verify's one return is not the length check:\n{verify}"
    );
    assert!(
        verify.contains("|="),
        "FxMac1Key::verify does not fold the differences:\n{verify}"
    );
    let eq_lines: Vec<&str> = verify.lines().filter(|l| l.contains("==")).collect();
    assert_eq!(
        eq_lines.len(),
        1,
        "FxMac1Key::verify compares with == more than once:\n{verify}"
    );
    assert!(
        eq_lines[0].contains("black_box(diff) == 0"),
        "FxMac1Key::verify's one == is not the test of the folded byte:\n{verify}"
    );
    assert!(
        !verify.contains(".eq(") && !verify.contains("break"),
        "FxMac1Key::verify compares or stops early:\n{verify}"
    );
}

/// FX-12(3): dropping the secret key overwrites its bytes. Broken: a `Drop`
/// that only releases the key (an empty body), or no `Drop` at all.
#[test]
fn the_secret_key_is_overwritten_on_drop() {
    let code = mac_code();
    let drop = block(&code, "impl Drop for FxMac1Key", "fn drop(", "\n    }\n");

    assert!(
        drop.contains("hiss::zeroize::zeroize_array(&mut self.0);"),
        "FxMac1Key's Drop does not overwrite the key:\n{drop}"
    );
}

/// FX-12(3): the derivation leaves no copy of the key behind in a
/// temporary of the crate's own: the digest is written straight into the
/// key's array. Broken: `Self(...finalize())`, whose by-value result is a
/// second copy that nothing overwrites.
#[test]
fn the_secret_key_is_derived_in_place() {
    let code = mac_code();
    let derive = block(&code, "impl FxMac1Key {", "fn derive(", "\n    }\n");

    assert!(
        derive.contains(".finalize_at(&mut key.0);"),
        "FxMac1Key::derive does not write into the key's own array:\n{derive}"
    );
    assert!(
        !derive.contains(".finalize()"),
        "FxMac1Key::derive returns the digest by value first:\n{derive}"
    );
}
