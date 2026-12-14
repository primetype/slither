//! The whole published KEM surface as exact lists, read from the source
//! text of every non-test file under `src/`: the exported macros, the
//! `pub use` statements that reach a KEM item, the members and trait impls
//! of the published KEM types, the KEM modules' visibility, every `pub`
//! item that names the family, and which of these carry `#[doc(hidden)]`.
//! A new public path to a KEM item, in any file and under any name, turns
//! one of them red. The two KEM fences in the library's unit tests read
//! only the files and spellings they name; this file reads every file, and
//! needs no feature.
//!
//! # How the source is read
//!
//! * **Which files.** The module tree is walked from `src/lib.rs` through
//!   every `mod name;` declaration. A declaration whose attributes include
//!   `#[cfg(test)]` or `#[cfg(doctest)]`, written exactly so, makes that
//!   file and its whole subtree a test file, which is not read. Any other
//!   `cfg` (`cfg(any(test, feature = "test-util"))` included) is read. Every
//!   `.rs` file found under `src/` must be reached by the walk, or the scan
//!   fails and names it.
//! * **Inline test modules.** A `mod name { … }` carrying one of those two
//!   attributes is removed from its `mod` keyword to its matching brace, and
//!   nothing else is: an item after the block is read. Other items carrying
//!   `#[cfg(test)]` are read.
//! * **Comments and literals.** Line, block and doc comments are dropped and
//!   every string, byte-string, raw-string and char literal is one opaque
//!   token, so text in a comment or a literal neither satisfies nor trips a
//!   list. Each file's brackets must balance after this, which is checked.
//! * **KEM identifiers.** A fixed list (the published names, the hidden
//!   plumbing, the private names that must stay private, and the KEM-only
//!   modules), joined with every name declared at module level inside a
//!   KEM-only module. A KEM-only module is one named `kem`, starting
//!   `kem_`, or one of `fragment`, `frag_table`, `resp_frag_table` and
//!   `unconfirmed`; the module list below names each, so a rename shows.
//! * **Aliases.** Every `type X = …;` outside impls and trait bodies and
//!   every `use … as X`, of any visibility, is an alias. An alias of a KEM
//!   identifier is a KEM identifier too, so a `pub` signature naming a
//!   private alias of a KEM type is listed; an impl on an alias of a
//!   published type is that type's impl.
//! * **`pub`.** Written `pub` exactly (`pub(crate)` and the like are not
//!   public), or a macro variable directly before an item keyword
//!   (`$vis use …`, `$vis fn …`), which the caller can make `pub`. A `pub`
//!   item whose name is a macro variable is listed as `$name`. A `pub
//!   trait` or `pub enum` is read through its body, whose items and
//!   variant fields are public with it.
//! * **`pub use`.** A statement is listed when one of its leaf paths has a
//!   KEM identifier, a KEM-only module or a published type among its
//!   segments or as its alias, starts at `hiss` (which holds `PqIK`,
//!   `PqIKpsk1` and the ML-KEM parameter sets), ends in a glob, or ends in
//!   a module of this crate (or `self`, `crate`, `super`), or when it is
//!   written inside a macro body: the last three reach KEM items under a
//!   path no name list can foresee. A `pub extern crate X as Y` is read as
//!   a re-export of `X`. An alias is checked on both sides, and the listed
//!   statement keeps its `as X`, so a new alias of a listed item is a new
//!   entry.
//! * **Items anywhere.** Impls, `pub` items and `#[macro_export]` are found
//!   at any depth, so an `impl` inside a function, a `const _` block or a
//!   macro invocation's arguments is read like one at module level. A
//!   trait impl of any type whose trait path or associated types name a
//!   published type is listed with the published type's.
//! * **Nothing from outside the tree.** An `include!` or a `path`
//!   attribute in a non-test file would compile source the walk does not
//!   read; there are none, and a pin says so.
//! * **KEM macro invocations.** Every invocation of a macro whose name is
//!   a KEM identifier is listed: a stamp invoked in this crate would
//!   declare a public KEM suite here, which the scan does not expand.
//!
//! # What this does not cover
//!
//! A source scan sees what is written, not what a macro or a derive
//! expands to, nor what the compiler infers:
//!
//! * The items `kem_channel!` and `kem_channel_psk!` generate in a
//!   consumer's crate: the suite type, hiss's `PqIK` / `PqIKpsk1` machines
//!   and their message types, and the suite's `Channel`, `KemChannel`,
//!   `SessionKeys`, `Handshake` and `HandshakeSteps` impls. They are pinned
//!   by the stamps' doctests in `src/packet/kem_suite.rs`, by
//!   `tests/kem_public.rs` (suites declared outside the crate, with their
//!   names and sizes) and by `src/doc_kem_names.rs`.
//! * Items a macro builds from its arguments, here or in a consumer. A
//!   macro body is read as tokens like other code, so an item or a
//!   `pub use` written literally in it is listed (`impl SoftwareKem for
//!   $marker` is one), but a KEM path passed in as an argument is not
//!   attributed to anything: a new macro whose body writes a `pub` item or
//!   a `pub use` from its variables is listed as such (`type crate::$n`,
//!   a macro-body re-export), not by the KEM item it ends up naming, and a
//!   new invocation of a macro that is not a KEM macro is not listed. The real `SoftwareKem` impls are built
//!   this way by the private `software_kem!`; what bounds them here is the
//!   seal, whose two `Sealed` impls are plain source, and
//!   `tests/kem_public.rs` drives both parameter sets.
//! * What a derive generates: `UnconfirmedError`'s derives are listed by
//!   name, not their expansion (its `Display` text is pinned by
//!   `tests/kem_public.rs`).
//! * Auto traits and blanket impls, which the rendered docs show and the
//!   source never writes for the type. No test pins the auto traits of the
//!   published types themselves; a `Send` bound on the KEM identity or its
//!   generator is caught by a doctest in `src/doc_kem_names.rs` and by
//!   `tests/kem_public.rs`.
//! * Tuple-struct fields (no published KEM type has one), and `cfg`: an
//!   item under any `cfg` other than the two above is listed whatever the
//!   features, so a list is the union over every configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

// ═══════════════════════════════════════════════════════════════════════
// The names
// ═══════════════════════════════════════════════════════════════════════

/// The KEM family's names that are fixed whatever the code declares.
const KEM_NAMES: &[&str] = &[
    // Published.
    "kem_channel",
    "kem_channel_psk",
    "PqIK",
    "PqIKpsk1",
    "SoftwareKemIdentity",
    "SoftwareKem",
    "SoftwareKemProvider",
    "check_claim",
    "check_claim_with",
    "CheckedClaim",
    "claimed_static",
    "claimed_timestamp",
    "Answering",
    "UnconfirmedError",
    "NeverConfirmed",
    "PKT_INIT_FRAG",
    "PKT_RESP_FRAG",
    "INIT_FRAG_HEADER_LEN",
    "RESP_FRAG_HEADER_LEN",
    // Public for the macros' expansion, hidden from the docs.
    "KemChannel",
    "frag_count",
    "chunk_len",
    "INIT_FRAG_OVERHEAD",
    "RESP_FRAG_OVERHEAD",
    "__kem_channel_impl",
    "__kem_handshake_impl",
    "__kem_write_msg1",
    "__kem_complete",
    // The family seam's KEM witness: public, hidden.
    "KemOnlyOf",
    // Private, and to stay so.
    "chunk_offset",
    "UNCONFIRMED_LIFETIME",
    "poll_confirmed",
    "KemCommand",
];

/// The KEM-only modules not caught by the `kem` / `kem_` naming rule.
const KEM_MODULES: &[&str] = &["fragment", "frag_table", "resp_frag_table", "unconfirmed"];

/// The published types whose members and trait impls are listed. `Claimed`
/// is shared with the DH family and carries the two KEM claim checks.
const PUBLISHED_TYPES: &[&str] = &[
    "Answering",
    "CheckedClaim",
    "Claimed",
    "SoftwareKemIdentity",
    "SoftwareKemProvider",
    "UnconfirmedError",
];

/// The published trait whose items and seal are listed.
const PUBLISHED_TRAIT: &str = "SoftwareKem";

fn is_kem_module(name: &str) -> bool {
    name == "kem" || name.starts_with("kem_") || KEM_MODULES.contains(&name)
}

// ═══════════════════════════════════════════════════════════════════════
// Tokens
// ═══════════════════════════════════════════════════════════════════════

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Punct(String),
    /// A string, byte-string, char or number literal, as written.
    Lit(String),
    Lifetime,
    /// An attribute, its inside rendered without the `#[` `]`.
    Attr {
        inner: bool,
        text: String,
    },
}

impl Tok {
    fn is_ident(&self, s: &str) -> bool {
        matches!(self, Tok::Ident(x) if x == s)
    }
    fn is_punct(&self, s: &str) -> bool {
        matches!(self, Tok::Punct(x) if x == s)
    }
    fn ident(&self) -> Option<&str> {
        match self {
            Tok::Ident(x) => Some(x),
            _ => None,
        }
    }
    fn outer_attr(&self) -> Option<&str> {
        match self {
            Tok::Attr { inner: false, text } => Some(text),
            _ => None,
        }
    }
    fn text(&self) -> &str {
        match self {
            Tok::Ident(x) | Tok::Punct(x) | Tok::Lit(x) => x,
            Tok::Lifetime => "'_",
            Tok::Attr { text, .. } => text,
        }
    }
    fn is_word(&self) -> bool {
        matches!(self, Tok::Ident(_) | Tok::Lit(_) | Tok::Lifetime)
    }
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The end of a quoted literal opened at `at` (the opening quote), escapes
/// honoured.
fn quoted_end(b: &[u8], at: usize, quote: u8) -> usize {
    let mut i = at + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == quote => return i + 1,
            _ => i += 1,
        }
    }
    panic!("unterminated literal at byte {at}");
}

/// The end of a raw string whose `r` is at `at`.
fn raw_end(b: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    let mut hashes = 0;
    while b[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    assert_eq!(b[i], b'"', "raw string at byte {at}");
    i += 1;
    loop {
        assert!(i < b.len(), "unterminated raw string at byte {at}");
        if b[i] == b'"'
            && b[i + 1..]
                .iter()
                .take(hashes)
                .filter(|c| **c == b'#')
                .count()
                == hashes
        {
            return i + 1 + hashes;
        }
        i += 1;
    }
}

/// Tokens of Rust source, comments dropped and literals opaque.
fn lex(src: &str) -> Vec<Tok> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied().unwrap_or(0);
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && next == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && next == b'*' {
            let mut depth = 0;
            loop {
                assert!(i < b.len(), "unterminated block comment");
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'"' {
            let end = quoted_end(b, i, b'"');
            out.push(Tok::Lit(src[i..end].to_string()));
            i = end;
        } else if c == b'\'' {
            // A char literal, or a lifetime.
            if next == b'\\' {
                let mut j = i + 3;
                while b[j] != b'\'' {
                    j += 1;
                }
                out.push(Tok::Lit(src[i..=j].to_string()));
                i = j + 1;
            } else if b.get(i + 2) == Some(&b'\'') {
                out.push(Tok::Lit(src[i..i + 3].to_string()));
                i += 3;
            } else if next >= 0x80 {
                // A multi-byte char literal.
                let mut j = i + 1;
                while b[j] != b'\'' {
                    j += 1;
                }
                out.push(Tok::Lit(src[i..=j].to_string()));
                i = j + 1;
            } else {
                i += 1;
                while i < b.len() && is_ident_char(b[i]) {
                    i += 1;
                }
                out.push(Tok::Lifetime);
            }
        } else if is_ident_start(c) {
            // Literal prefixes: b"", b'', br"", r"", r#"", c"", cr"".
            let raw_at = match (c, next, b.get(i + 2).copied().unwrap_or(0)) {
                (b'r', b'"' | b'#', third) if next == b'"' || third == b'"' || third == b'#' => {
                    Some(i)
                }
                (b'b' | b'c', b'r', b'"' | b'#') => Some(i + 1),
                _ => None,
            };
            if let Some(r) = raw_at {
                let end = raw_end(b, r);
                out.push(Tok::Lit(src[i..end].to_string()));
                i = end;
                continue;
            }
            if (c == b'b' || c == b'c') && (next == b'"' || next == b'\'') {
                let end = quoted_end(b, i + 1, next);
                out.push(Tok::Lit(src[i..end].to_string()));
                i = end;
                continue;
            }
            let mut start = i;
            if c == b'r' && next == b'#' {
                // A raw identifier.
                start = i + 2;
                i += 2;
            }
            while i < b.len() && is_ident_char(b[i]) {
                i += 1;
            }
            out.push(Tok::Ident(src[start..i].to_string()));
        } else if c.is_ascii_digit() {
            while i < b.len()
                && (is_ident_char(b[i])
                    || (b[i] == b'.' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())))
            {
                i += 1;
            }
            out.push(Tok::Lit("0".to_string()));
        } else {
            let two = &src[i..(i + 2).min(b.len())];
            if matches!(two, "::" | "->" | "=>") {
                out.push(Tok::Punct(two.to_string()));
                i += 2;
            } else {
                assert!(c.is_ascii(), "unexpected byte {c:#x} outside a literal");
                out.push(Tok::Punct((c as char).to_string()));
                i += 1;
            }
        }
    }
    fold_attributes(out)
}

/// Tokens rendered as one line: a space between two words, before a macro
/// variable that follows a word, and after a comma.
fn render(toks: &[Tok]) -> String {
    let mut s = String::new();
    let mut prev: Option<&Tok> = None;
    for t in toks {
        if let Some(p) = prev
            && ((p.is_word() && (t.is_word() || t.is_punct("$"))) || p.is_punct(","))
        {
            s.push(' ');
        }
        s.push_str(t.text());
        prev = Some(t);
    }
    s
}

/// `#[…]` and `#![…]` folded into one attribute token each.
fn fold_attributes(toks: Vec<Tok>) -> Vec<Tok> {
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if toks[i].is_punct("#") {
            let inner = toks.get(i + 1).is_some_and(|t| t.is_punct("!"));
            let open = if inner { i + 2 } else { i + 1 };
            if toks.get(open).is_some_and(|t| t.is_punct("[")) {
                let mut depth = 0;
                let mut j = open;
                loop {
                    if toks[j].is_punct("[") {
                        depth += 1;
                    } else if toks[j].is_punct("]") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                out.push(Tok::Attr {
                    inner,
                    text: render(&toks[open + 1..j]),
                });
                i = j + 1;
                continue;
            }
        }
        out.push(toks[i].clone());
        i += 1;
    }
    out
}

/// The words of an attribute's text.
fn words(attr: &str) -> impl Iterator<Item = &str> {
    attr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

/// Whether an attribute hides its item from the docs: `doc(hidden)`, in any
/// spelling that lists `hidden` among a `doc(…)`'s arguments, `cfg_attr`
/// included.
fn is_hidden(attr: &str) -> bool {
    attr.match_indices("doc(").any(|(at, _)| {
        let args = &attr[at + 4..];
        let end = args.find(')').unwrap_or(args.len());
        args[..end].split(',').any(|a| a.trim() == "hidden")
    })
}

/// Whether an attribute sets a module's file: `path = …`, `cfg_attr`
/// included (an attribute renders `=` without spaces around it).
fn is_path_attr(attr: &str) -> bool {
    attr.starts_with("path=") || attr.contains("(path=") || attr.contains(", path=")
}

fn is_test_cfg(attr: &str) -> bool {
    attr == "cfg(test)" || attr == "cfg(doctest)"
}

/// The outer attributes written directly before index `at`.
fn attrs_before(toks: &[Tok], at: usize) -> Vec<String> {
    toks[..at]
        .iter()
        .rev()
        .map_while(|t| t.outer_attr().map(str::to_string))
        .collect()
}

/// The index of the token that closes the group opened at `open`.
fn close_of(toks: &[Tok], open: usize) -> usize {
    let (o, c) = match toks[open].text() {
        "{" => ("{", "}"),
        "(" => ("(", ")"),
        "[" => ("[", "]"),
        other => panic!("not a group opener: {other}"),
    };
    let mut depth = 0;
    for (j, t) in toks.iter().enumerate().skip(open) {
        if t.is_punct(o) {
            depth += 1;
        } else if t.is_punct(c) {
            depth -= 1;
            if depth == 0 {
                return j;
            }
        }
    }
    panic!("unclosed {o}");
}

/// The index of the first token in `from..` that is one of `stops` outside
/// every `()`, `[]` and `{}` group (a group opened by a stop is not entered).
fn find_at_depth0(toks: &[Tok], from: usize, stops: &[&str]) -> usize {
    let mut j = from;
    while j < toks.len() {
        let t = &toks[j];
        if stops.iter().any(|s| t.is_punct(s)) {
            return j;
        }
        if t.is_punct("(") || t.is_punct("[") || t.is_punct("{") {
            j = close_of(toks, j);
        }
        j += 1;
    }
    toks.len()
}

/// The visibility written before index `at` (`at` is the item keyword),
/// with the index where it starts.
fn visibility_before(toks: &[Tok], at: usize) -> (String, usize) {
    if at >= 1 && toks[at - 1].is_ident("pub") {
        return ("pub".to_string(), at - 1);
    }
    if at >= 1 && toks[at - 1].is_punct(")") {
        let mut j = at - 1;
        while j > 0 && !toks[j].is_punct("(") {
            j -= 1;
        }
        if j >= 1 && toks[j - 1].is_ident("pub") {
            return (render(&toks[j - 1..at]), j - 1);
        }
    }
    (String::new(), at)
}

/// The item keywords a macro's `$vis` fragment can stand before.
const VIS_KEYWORDS: &[&str] = &[
    "use", "fn", "const", "static", "type", "struct", "enum", "trait", "union", "mod", "extern",
    "unsafe", "async",
];

/// Whether a visibility that may be `pub` starts at `at`, and the index
/// after it: `pub` written exactly, or a macro variable directly before an
/// item keyword (`$vis use …`, `$vis fn …`), which a `vis` fragment makes
/// `pub` at the caller's choice.
fn pub_at(toks: &[Tok], at: usize) -> Option<usize> {
    if toks[at].is_ident("pub") {
        return (!toks.get(at + 1).is_some_and(|t| t.is_punct("("))).then_some(at + 1);
    }
    let fragment = toks[at].is_punct("$")
        && toks.get(at + 1).is_some_and(|t| t.ident().is_some())
        && toks
            .get(at + 2)
            .is_some_and(|t| VIS_KEYWORDS.iter().any(|k| t.is_ident(k)));
    fragment.then_some(at + 2)
}

// ═══════════════════════════════════════════════════════════════════════
// The module tree
// ═══════════════════════════════════════════════════════════════════════

/// One non-test source file, test modules removed.
struct Source {
    /// Relative to the crate root, `/`-separated.
    file: String,
    /// `crate`, `crate::packet`, …
    module: String,
    toks: Vec<Tok>,
    /// Inline modules: `(open brace, close brace, name, is KEM-only)`.
    inline: Vec<(usize, usize, String, bool)>,
    /// Whether the file is a KEM-only module or inside one.
    kem_file: bool,
}

impl Source {
    /// The module path of the code at index `at`.
    fn module_at(&self, at: usize) -> String {
        let mut m = self.module.clone();
        for (open, close, name, _) in &self.inline {
            if *open < at && at < *close {
                m.push_str("::");
                m.push_str(name);
            }
        }
        m
    }

    /// Whether index `at` is inside a KEM-only module.
    fn in_kem(&self, at: usize) -> bool {
        self.kem_file
            || self
                .inline
                .iter()
                .any(|(open, close, _, kem)| *kem && *open < at && at < *close)
    }
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("under the crate root")
        .to_string_lossy()
        .replace('\\', "/")
}

/// A `mod name;` declaration.
struct FileMod {
    name: String,
    /// The inline modules around the declaration, outermost first.
    inline: Vec<String>,
    test: bool,
}

/// Removes inline test modules; returns the remaining tokens and the
/// declared file modules.
fn strip_tests(toks: Vec<Tok>) -> (Vec<Tok>, Vec<FileMod>) {
    // Pass 1: drop every inline test module, keeping its `mod name;` peers.
    let mut out: Vec<Tok> = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if toks[i].is_ident("mod")
            && let (Some(Tok::Ident(_)), Some(after)) = (toks.get(i + 1), toks.get(i + 2))
        {
            let attrs = attrs_before(&toks, visibility_before(&toks, i).1);
            if after.is_punct("{") && attrs.iter().any(|a| is_test_cfg(a)) {
                // Drop the attributes and visibility already pushed.
                let start = visibility_before(&toks, i).1 - attrs.len();
                out.truncate(out.len() - (i - start));
                i = close_of(&toks, i + 2) + 1;
                continue;
            }
        }
        out.push(toks[i].clone());
        i += 1;
    }
    // Pass 2: file module declarations, with the inline modules around them.
    let mut decls = Vec::new();
    for (i, t) in out.iter().enumerate() {
        if !t.is_ident("mod") {
            continue;
        }
        let (Some(Tok::Ident(name)), Some(after)) = (out.get(i + 1), out.get(i + 2)) else {
            continue;
        };
        if !after.is_punct(";") {
            continue;
        }
        let vis_at = visibility_before(&out, i).1;
        let test = attrs_before(&out, vis_at).iter().any(|a| is_test_cfg(a));
        let inline = inline_modules(&out)
            .into_iter()
            .filter(|(open, close, _)| *open < i && i < *close)
            .map(|(_, _, n)| n)
            .collect();
        decls.push(FileMod {
            name: name.clone(),
            inline,
            test,
        });
    }
    (out, decls)
}

/// Every inline `mod name { … }`: `(open, close, name)`, outermost first.
fn inline_modules(toks: &[Tok]) -> Vec<(usize, usize, String)> {
    let mut v = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if t.is_ident("mod")
            && let (Some(Tok::Ident(name)), Some(open)) = (toks.get(i + 1), toks.get(i + 2))
            && open.is_punct("{")
        {
            v.push((i + 2, close_of(toks, i + 2), name.clone()));
        }
    }
    v
}

fn braces_balance(file: &str, toks: &[Tok]) {
    let mut depth: i64 = 0;
    for t in toks {
        for (o, c) in [("{", "}"), ("(", ")"), ("[", "]")] {
            if t.is_punct(o) {
                depth += 1;
            } else if t.is_punct(c) {
                depth -= 1;
            }
        }
        assert!(depth >= 0, "{file}: a group closes before it opens");
    }
    assert_eq!(depth, 0, "{file}: groups do not balance after lexing");
}

/// Every non-test file of the crate, read from the module tree.
fn sources() -> &'static [Source] {
    static SOURCES: OnceLock<Vec<Source>> = OnceLock::new();
    SOURCES.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let src = root.join("src");
        let mut all_files = BTreeSet::new();
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
            {
                let path = entry.expect("directory entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    all_files.insert(path);
                }
            }
        }

        let mut reached = BTreeSet::new();
        let mut out = Vec::new();
        // (file, directory of its children, module path, is test, is KEM-only)
        let mut queue = vec![(
            src.join("lib.rs"),
            src.clone(),
            "crate".to_string(),
            false,
            false,
        )];
        while let Some((path, dir, module, test, kem)) = queue.pop() {
            assert!(
                reached.insert(path.clone()),
                "{} is declared twice",
                path.display()
            );
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            let file = relative(&root, &path);
            let toks = lex(&text);
            braces_balance(&file, &toks);
            let (toks, decls) = strip_tests(toks);
            for FileMod {
                name,
                inline,
                test: decl_test,
            } in decls
            {
                let mut base = dir.clone();
                let mut child_module = module.clone();
                let mut child_kem = kem;
                for n in &inline {
                    base.push(n);
                    child_module = format!("{child_module}::{n}");
                    child_kem |= is_kem_module(n);
                }
                let flat = base.join(format!("{name}.rs"));
                let nested = base.join(&name).join("mod.rs");
                let child = match (flat.is_file(), nested.is_file()) {
                    (true, false) => flat,
                    (false, true) => nested,
                    _ => panic!("{file}: module `{name}` has no single file"),
                };
                queue.push((
                    child,
                    base.join(&name),
                    format!("{child_module}::{name}"),
                    test || decl_test,
                    child_kem || is_kem_module(&name),
                ));
            }
            if !test {
                let inline = inline_modules(&toks)
                    .into_iter()
                    .map(|(o, c, n)| {
                        let k = is_kem_module(&n);
                        (o, c, n, k)
                    })
                    .collect();
                out.push(Source {
                    file,
                    module,
                    toks,
                    inline,
                    kem_file: kem,
                });
            }
        }
        let orphans: Vec<_> = all_files.difference(&reached).collect();
        assert!(
            orphans.is_empty(),
            "files under src/ that no module declares: {orphans:?}"
        );
        out.sort_by(|a, b| a.file.cmp(&b.file));
        out
    })
}

// ═══════════════════════════════════════════════════════════════════════
// The scan
// ═══════════════════════════════════════════════════════════════════════

/// An `impl` block.
struct Impl {
    file: usize,
    /// Whether the block sits inside a KEM-only module.
    in_kem: bool,
    trait_name: Option<String>,
    self_base: String,
    self_text: String,
    /// The identifiers of the trait path and of the associated types'
    /// definitions (a trait impl naming a published type there is listed).
    names: BTreeSet<String>,
    hidden: bool,
    open: usize,
    close: usize,
}

/// A `pub` item (written `pub`, or with a `$vis` that may be).
struct PubItem {
    label: String,
    name: String,
    owner: Option<String>,
    header_idents: BTreeSet<String>,
    /// Its header takes a macro variable: what it names is the caller's.
    from_macro: bool,
    hidden: bool,
    in_kem: bool,
}

/// The last identifier of a path at angle depth 0, before its generics.
fn base_ident(toks: &[Tok]) -> String {
    let mut last = String::new();
    for t in toks {
        if t.is_punct("<") {
            break;
        }
        if let Some(x) = t.ident()
            && x != "dyn"
            && x != "mut"
        {
            last = x.to_string();
        }
    }
    last
}

fn impls(s: &Source, file: usize) -> Vec<Impl> {
    let toks = &s.toks;
    let mut v = Vec::new();
    for i in 0..toks.len() {
        if !toks[i].is_ident("impl") {
            continue;
        }
        // `(`, `[` and `,` too: an impl block passed to a macro as an
        // argument, or written in a `$( … )*` repetition, is still one.
        let item_position = i == 0
            || matches!(&toks[i - 1], Tok::Attr { .. })
            || ["{", "}", ";", "(", "[", ","]
                .iter()
                .any(|p| toks[i - 1].is_punct(p))
            || toks[i - 1].is_ident("unsafe")
            || toks[i - 1].is_ident("default");
        if !item_position {
            continue;
        }
        let mut j = i + 1;
        if toks[j].is_punct("<") {
            let mut depth = 0;
            loop {
                if toks[j].is_punct("<") {
                    depth += 1;
                } else if toks[j].is_punct(">") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            j += 1;
        }
        let open = find_at_depth0(toks, j, &["{"]);
        let header = &toks[j..open];
        let mut angle = 0;
        let mut for_at = None;
        let mut where_at = header.len();
        for (k, t) in header.iter().enumerate() {
            if t.is_punct("<") {
                angle += 1;
            } else if t.is_punct(">") {
                angle -= 1;
            } else if angle == 0
                && t.is_ident("for")
                && !header.get(k + 1).is_some_and(|n| n.is_punct("<"))
                && for_at.is_none()
            {
                for_at = Some(k);
            } else if angle == 0 && t.is_ident("where") {
                where_at = k;
                break;
            }
        }
        let (trait_name, self_toks) = match for_at {
            Some(f) => {
                let tr = &header[..f];
                let neg = if tr.first().is_some_and(|t| t.is_punct("!")) {
                    "!"
                } else {
                    ""
                };
                (
                    Some(format!("{neg}{}", base_ident(tr))),
                    &header[f + 1..where_at],
                )
            }
            None => (None, &header[..where_at]),
        };
        let start = if i >= 1 && toks[i - 1].is_ident("unsafe") {
            i - 1
        } else {
            i
        };
        let close = close_of(toks, open);
        let mut names: BTreeSet<String> = BTreeSet::new();
        if let Some(f) = for_at {
            names.extend(
                header[..f]
                    .iter()
                    .filter_map(|t| t.ident().map(str::to_string)),
            );
            // Associated types written directly in the body.
            let mut k = open + 1;
            while k < close {
                if toks[k].is_ident("type") {
                    let end = find_at_depth0(toks, k, &[";"]);
                    names.extend(
                        toks[k + 2..end]
                            .iter()
                            .filter_map(|t| t.ident().map(str::to_string)),
                    );
                    k = end;
                } else if toks[k].is_punct("{") {
                    k = close_of(toks, k);
                }
                k += 1;
            }
        }
        v.push(Impl {
            file,
            in_kem: s.in_kem(i),
            trait_name,
            self_base: base_ident(self_toks),
            self_text: render(self_toks),
            names,
            hidden: attrs_before(toks, start).iter().any(|a| is_hidden(a)),
            open,
            close,
        });
    }
    v
}

const ITEM_KINDS: &[&str] = &[
    "fn", "const", "static", "type", "struct", "enum", "trait", "union", "mod", "crate",
];

/// Every `pub` item, field included, of one file.
fn pub_items(s: &Source, impls: &[&Impl], structs: &[(usize, usize, String)]) -> Vec<PubItem> {
    let toks = &s.toks;
    let mut v = Vec::new();
    for i in 0..toks.len() {
        let Some(mut j) = pub_at(toks, i) else {
            continue;
        };
        if toks.get(j).is_none_or(|t| t.is_ident("use")) {
            continue;
        }
        loop {
            let t = &toks[j];
            let next_is_fn_like = toks.get(j + 1).is_some_and(|n| {
                ["fn", "unsafe", "async", "extern"]
                    .iter()
                    .any(|k| n.is_ident(k))
            });
            if (t.is_ident("const") && next_is_fn_like)
                || t.is_ident("async")
                || t.is_ident("unsafe")
                || t.is_ident("safe")
            {
                j += 1;
            } else if t.is_ident("extern") && toks[j + 1].is_ident("crate") {
                j += 1;
                break;
            } else if t.is_ident("extern") {
                j += 1;
                if matches!(toks[j], Tok::Lit(_)) {
                    j += 1;
                }
            } else {
                break;
            }
        }
        let kind_tok = &toks[j];
        let (kind, name_at) = match kind_tok.ident() {
            Some(k) if ITEM_KINDS.contains(&k) => {
                let mut n = j + 1;
                if toks[n].is_ident("mut") {
                    n += 1;
                }
                (k.to_string(), n)
            }
            Some(_) if toks.get(j + 1).is_some_and(|t| t.is_punct(":")) => ("field".to_string(), j),
            _ => continue,
        };
        // A name a macro takes as an argument is kept as `$n`.
        let name = match (&toks[name_at], toks.get(name_at + 1).and_then(Tok::ident)) {
            (Tok::Ident(x), _) => x.clone(),
            (t, Some(x)) if t.is_punct("$") => format!("${x}"),
            _ => continue,
        };
        let end = match kind.as_str() {
            "fn" | "struct" | "union" => find_at_depth0(toks, name_at, &["{", ";"]),
            // A trait's items and an enum's variants are public with it.
            "trait" | "enum" => {
                let at = find_at_depth0(toks, name_at, &["{", ";"]);
                if at < toks.len() && toks[at].is_punct("{") {
                    close_of(toks, at)
                } else {
                    at
                }
            }
            "field" => find_at_depth0(toks, name_at, &[",", "}"]),
            _ => find_at_depth0(toks, name_at, &[";"]),
        };
        let header_idents = toks[name_at..end.min(toks.len())]
            .iter()
            .filter_map(|t| t.ident().map(str::to_string))
            .collect();
        let from_macro = toks[i..end.min(toks.len())].iter().any(|t| t.is_punct("$"));
        let owner_impl = impls
            .iter()
            .filter(|m| m.open < i && i < m.close)
            .max_by_key(|m| m.open);
        let owner = if kind == "field" {
            structs
                .iter()
                .filter(|(o, c, _)| *o < i && i < *c)
                .max_by_key(|(o, _, _)| *o)
                .map(|(_, _, n)| n.clone())
        } else {
            owner_impl.map(|m| m.self_base.clone())
        };
        let label = match (&owner, kind.as_str()) {
            (Some(o), "field") => format!("field {o}.{name}"),
            (Some(o), k) => format!("{k} {o}::{name}"),
            (None, k) => format!("{k} {}::{name}", s.module_at(i)),
        };
        let hidden = attrs_before(toks, i).iter().any(|a| is_hidden(a))
            || owner_impl.is_some_and(|m| m.hidden && kind != "field");
        v.push(PubItem {
            label,
            name,
            owner,
            header_idents,
            from_macro,
            hidden,
            in_kem: s.in_kem(i),
        });
    }
    v
}

/// Every `struct`/`union`/`enum` with a brace body: `(open, close, name)`.
fn type_bodies(toks: &[Tok]) -> Vec<(usize, usize, String)> {
    let mut v = Vec::new();
    for i in 0..toks.len() {
        let is_def =
            toks[i].is_ident("struct") || toks[i].is_ident("union") || toks[i].is_ident("enum");
        if !is_def {
            continue;
        }
        let Some(Tok::Ident(name)) = toks.get(i + 1) else {
            continue;
        };
        let at = find_at_depth0(toks, i + 2, &["{", ";"]);
        if at < toks.len() && toks[at].is_punct("{") {
            v.push((at, close_of(toks, at), name.clone()));
        }
    }
    v
}

/// One leaf of a `use` tree: its path segments and its alias.
#[derive(Debug)]
struct Leaf {
    path: Vec<String>,
    alias: Option<String>,
}

fn use_leaves(toks: &[Tok], prefix: &[String], i: &mut usize, out: &mut Vec<Leaf>) {
    let mut path = prefix.to_vec();
    loop {
        let t = &toks[*i];
        if t.is_punct("::") {
            *i += 1;
        } else if t.is_punct("{") {
            *i += 1;
            loop {
                if toks[*i].is_punct("}") {
                    *i += 1;
                    return;
                }
                use_leaves(toks, &path, i, out);
                if toks[*i].is_punct(",") {
                    *i += 1;
                }
            }
        } else if t.is_punct("*") {
            path.push("*".to_string());
            *i += 1;
        } else if let Some(x) = t.ident() {
            path.push(x.to_string());
            *i += 1;
            if toks[*i].is_ident("as") {
                let alias = toks[*i + 1].ident().map(str::to_string);
                *i += 2;
                out.push(Leaf { path, alias });
                return;
            }
        } else {
            out.push(Leaf { path, alias: None });
            return;
        }
    }
}

fn idents_of(toks: &[Tok]) -> BTreeSet<String> {
    toks.iter()
        .filter_map(|t| t.ident().map(str::to_string))
        .collect()
}

/// Every alias of one file, of any visibility: `type X = …;` outside impls
/// and trait bodies (an associated type is not one), and every `use … as
/// X`. Each is `(X, the identifiers it names, the last one it names)`.
fn aliases(s: &Source, impls: &[Impl], file: usize) -> Vec<(String, BTreeSet<String>, String)> {
    let toks = &s.toks;
    let in_impl = |i: usize| {
        impls
            .iter()
            .any(|m| m.file == file && m.open < i && i < m.close)
    };
    let traits: Vec<(usize, usize)> = (0..toks.len())
        .filter(|&i| toks[i].is_ident("trait") && toks.get(i + 1).and_then(Tok::ident).is_some())
        .filter_map(|i| {
            let at = find_at_depth0(toks, i + 2, &["{", ";"]);
            (at < toks.len() && toks[at].is_punct("{")).then(|| (at, close_of(toks, at)))
        })
        .collect();
    let in_trait = |i: usize| traits.iter().any(|(o, c)| *o < i && i < *c);
    let mut v = Vec::new();
    for i in 0..toks.len() {
        if toks[i].is_ident("type") && !in_impl(i) && !in_trait(i) {
            let Some(name) = toks.get(i + 1).and_then(Tok::ident) else {
                continue;
            };
            let end = find_at_depth0(toks, i, &[";"]);
            let Some(eq) = (i + 2..end).find(|&k| toks[k].is_punct("=")) else {
                continue;
            };
            let rhs = &toks[eq + 1..end];
            v.push((name.to_string(), idents_of(rhs), base_ident(rhs)));
        } else if toks[i].is_ident("use") {
            let mut leaves = Vec::new();
            let mut k = i + 1;
            use_leaves(toks, &[], &mut k, &mut leaves);
            for l in leaves {
                if let Some(a) = l.alias.filter(|a| a != "_") {
                    let last = l.path.last().cloned().unwrap_or_default();
                    v.push((a, l.path.into_iter().collect(), last));
                }
            }
        }
    }
    v
}

/// The definition of a published type or trait.
struct Def {
    name: String,
    label: String,
    hidden: bool,
    derives: Vec<String>,
    /// An enum's variants, with whether each is hidden.
    variants: Vec<(String, bool)>,
}

/// Everything the lists are built from.
struct Scan {
    macros: Vec<(String, bool)>,
    /// `(module, statement, hidden, leaves, written inside a macro body)`.
    uses: Vec<(String, String, bool, Vec<Leaf>, bool)>,
    impls: Vec<Impl>,
    items: Vec<PubItem>,
    defs: Vec<Def>,
    /// The published trait's items: `(label, hidden)`.
    trait_items: Vec<(String, bool)>,
    /// Module declarations, inline or not: `(module path, visibility)`.
    mods: Vec<(String, String)>,
    /// Names declared at module level inside KEM-only modules.
    kem_declared: BTreeSet<String>,
    /// Every alias, of any visibility: a `type X = …;` outside impls and
    /// traits, or a `use … as X`. Its name, the identifiers of what it
    /// names, and the type it names (the last path segment).
    aliases: Vec<(String, BTreeSet<String>, String)>,
    /// Every `include!` and `path` attribute: `file: text`.
    imports: Vec<String>,
}

fn scan() -> &'static Scan {
    static SCAN: OnceLock<Scan> = OnceLock::new();
    SCAN.get_or_init(|| {
        let sources = sources();
        let mut sc = Scan {
            macros: Vec::new(),
            uses: Vec::new(),
            impls: Vec::new(),
            items: Vec::new(),
            defs: Vec::new(),
            trait_items: Vec::new(),
            mods: Vec::new(),
            kem_declared: BTreeSet::new(),
            aliases: Vec::new(),
            imports: Vec::new(),
        };
        for (f, s) in sources.iter().enumerate() {
            sc.impls.extend(impls(s, f));
        }
        for (f, s) in sources.iter().enumerate() {
            sc.aliases.extend(aliases(s, &sc.impls, f));
        }
        // An impl on an alias of a published type is that type's impl.
        for m in &mut sc.impls {
            let mut base = m.self_base.clone();
            for _ in 0..8 {
                if PUBLISHED_TYPES.contains(&base.as_str()) {
                    break;
                }
                match sc.aliases.iter().find(|(n, _, _)| *n == base) {
                    Some((_, _, target)) if *target != base => base = target.clone(),
                    _ => break,
                }
            }
            if PUBLISHED_TYPES.contains(&base.as_str()) {
                m.self_base = base;
            }
        }
        for (f, s) in sources.iter().enumerate() {
            let toks = &s.toks;
            let mut depth = vec![0usize; toks.len() + 1];
            for (i, t) in toks.iter().enumerate() {
                depth[i + 1] = depth[i];
                if t.is_punct("{") {
                    depth[i + 1] += 1;
                } else if t.is_punct("}") {
                    depth[i + 1] -= 1;
                }
            }
            let file_impls: Vec<&Impl> = sc.impls.iter().filter(|m| m.file == f).collect();
            let bodies = type_bodies(toks);
            sc.items.extend(pub_items(s, &file_impls, &bodies));

            for i in 0..toks.len() {
                let t = &toks[i];
                // #[macro_export] macros.
                if t.is_ident("macro_rules") && toks[i + 1].is_punct("!") {
                    let name = toks[i + 2].ident().unwrap_or("?").to_string();
                    let attrs = attrs_before(toks, i);
                    if attrs.iter().any(|a| words(a).any(|w| w == "macro_export")) {
                        sc.macros
                            .push((name.clone(), attrs.iter().any(|a| is_hidden(a))));
                    }
                }
                // `include!` and `#[path = …]`: source the walk does not read.
                if t.is_ident("include") && toks.get(i + 1).is_some_and(|n| n.is_punct("!")) {
                    let end = find_at_depth0(toks, i, &[";"]).min(toks.len() - 1);
                    sc.imports
                        .push(format!("{}: {}", s.file, render(&toks[i..=end])));
                }
                if let Some(a) = t.outer_attr().or(match t {
                    Tok::Attr { inner: true, text } => Some(text.as_str()),
                    _ => None,
                }) && is_path_attr(a)
                {
                    sc.imports.push(format!("{}: #[{a}]", s.file));
                }
                // `pub use` statements, and `pub extern crate`, read as a
                // re-export of the crate it names.
                let re_export = pub_at(toks, i).filter(|&u| {
                    toks[u].is_ident("use")
                        || (toks[u].is_ident("extern") && toks[u + 1].is_ident("crate"))
                });
                if let Some(u) = re_export {
                    let end = find_at_depth0(toks, i, &[";"]);
                    let mut leaves = Vec::new();
                    if toks[u].is_ident("use") {
                        let mut k = u + 1;
                        use_leaves(toks, &[], &mut k, &mut leaves);
                    } else {
                        let alias = (toks[u + 3].is_ident("as"))
                            .then(|| toks[u + 4].ident().map(str::to_string))
                            .flatten();
                        leaves.push(Leaf {
                            path: vec![toks[u + 2].text().to_string()],
                            alias,
                        });
                    }
                    sc.uses.push((
                        s.module_at(i),
                        render(&toks[i..=end]),
                        attrs_before(toks, i).iter().any(|a| is_hidden(a)),
                        leaves,
                        toks[i..=end].iter().any(|t| t.is_punct("$")),
                    ));
                }
                // Module declarations.
                if t.is_ident("mod")
                    && let Some(Tok::Ident(name)) = toks.get(i + 1)
                    && (toks[i + 2].is_punct(";") || toks[i + 2].is_punct("{"))
                {
                    let (vis, vis_at) = visibility_before(toks, i);
                    if !attrs_before(toks, vis_at).iter().any(|a| is_test_cfg(a)) {
                        sc.mods.push((format!("{}::{name}", s.module_at(i)), vis));
                    }
                }
                // Names declared at module level inside a KEM-only module.
                let module_level = if s.kem_file {
                    depth[i] == 0
                } else {
                    s.inline
                        .iter()
                        .any(|(o, c, _, kem)| *kem && *o < i && i < *c && depth[i] == depth[*o] + 1)
                };
                if module_level {
                    let decl = [
                        "struct", "enum", "trait", "fn", "const", "static", "type", "union",
                    ]
                    .iter()
                    .any(|k| t.is_ident(k));
                    if decl {
                        let mut n = i + 1;
                        if toks[n].is_ident("mut") || toks[n].is_ident("fn") {
                            n += 1;
                        }
                        if let Some(x) = toks[n].ident()
                            && x != "_"
                        {
                            sc.kem_declared.insert(x.to_string());
                        }
                    } else if t.is_ident("macro_rules")
                        && let Some(x) = toks[i + 2].ident()
                    {
                        sc.kem_declared.insert(x.to_string());
                    }
                }
                // Published type definitions and the published trait.
                let def_kind = ["struct", "enum", "trait"].iter().find(|k| t.is_ident(k));
                if let (Some(kind), Some(Tok::Ident(name))) = (def_kind, toks.get(i + 1)) {
                    let published = PUBLISHED_TYPES.contains(&name.as_str())
                        || name.as_str() == PUBLISHED_TRAIT;
                    if published && !(i >= 1 && toks[i - 1].is_ident("impl")) {
                        let (vis, vis_at) = visibility_before(toks, i);
                        let attrs = attrs_before(toks, vis_at);
                        let hidden = attrs.iter().any(|a| is_hidden(a));
                        let derives = attrs
                            .iter()
                            .filter_map(|a| a.strip_prefix("derive(")?.strip_suffix(')'))
                            .flat_map(|d| d.split(", "))
                            .map(|d| d.rsplit("::").next().unwrap_or(d).to_string())
                            .collect();
                        let open = find_at_depth0(toks, i + 2, &["{", ";"]);
                        let mut variants = Vec::new();
                        if *kind == "enum" || *kind == "trait" {
                            let close = close_of(toks, open);
                            let mut k = open + 1;
                            while k < close {
                                let attrs = attrs_before(toks, k);
                                let tk = &toks[k];
                                if matches!(tk, Tok::Attr { .. }) {
                                    k += 1;
                                    continue;
                                }
                                let hid = attrs.iter().any(|a| is_hidden(a));
                                if *kind == "enum" {
                                    if let Some(x) = tk.ident() {
                                        variants.push((x.to_string(), hid));
                                    }
                                    k = find_at_depth0(toks, k, &[",", "}"]) + 1;
                                } else {
                                    let ik =
                                        ["fn", "type", "const"].iter().find(|x| tk.is_ident(x));
                                    if let Some(ik) = ik {
                                        let n = toks[k + 1].ident().unwrap_or("?");
                                        sc.trait_items.push((format!("{ik} {name}::{n}"), hid));
                                    }
                                    k = find_at_depth0(toks, k, &[";", "{"]);
                                    if toks[k].is_punct("{") {
                                        k = close_of(toks, k);
                                    }
                                    k += 1;
                                }
                            }
                        }
                        sc.defs.push(Def {
                            name: name.clone(),
                            label: format!("{vis} {kind} {}::{name}", s.module_at(i)),
                            hidden,
                            derives,
                            variants,
                        });
                    }
                }
            }
        }
        sc
    })
}

/// The KEM identifier set: the fixed names, the KEM-only modules and every
/// name declared at module level inside one.
fn kem_idents() -> BTreeSet<String> {
    let sc = scan();
    let mut set: BTreeSet<String> = KEM_NAMES.iter().map(|s| s.to_string()).collect();
    set.extend(sc.kem_declared.iter().cloned());
    for (m, _) in &sc.mods {
        let last = m.rsplit("::").next().unwrap_or(m);
        if is_kem_module(last) {
            set.insert(last.to_string());
        }
    }
    // An alias of a KEM identifier, of any visibility, is one too: a `pub`
    // signature naming it names the KEM item.
    loop {
        let before = set.len();
        for (name, named, _) in &sc.aliases {
            if named.iter().any(|n| names_kem(&set, n)) {
                set.insert(name.clone());
            }
        }
        if set.len() == before {
            break;
        }
    }
    set
}

fn names_kem(idents: &BTreeSet<String>, s: &str) -> bool {
    idents.contains(s) || is_kem_module(s)
}

/// A leaf that reaches the KEM family by name.
fn leaf_names_kem(idents: &BTreeSet<String>, l: &Leaf) -> bool {
    l.path.iter().any(|p| names_kem(idents, p))
        || l.alias.as_deref().is_some_and(|a| names_kem(idents, a))
}

/// A leaf that names a published type (`Claimed`, shared with the DH
/// family, included).
fn leaf_names_published(l: &Leaf) -> bool {
    l.path
        .iter()
        .chain(&l.alias)
        .any(|p| PUBLISHED_TYPES.contains(&p.as_str()))
}

/// A leaf that is a glob, or a module re-export.
fn leaf_reaches_module(l: &Leaf) -> bool {
    let modules: BTreeSet<&str> = scan()
        .mods
        .iter()
        .map(|(m, _)| m.rsplit("::").next().unwrap_or(m))
        .chain(["self", "crate", "super", "*"])
        .collect();
    l.path.last().is_some_and(|p| modules.contains(p.as_str()))
}

// ═══════════════════════════════════════════════════════════════════════
// The lists
// ═══════════════════════════════════════════════════════════════════════

fn listed_uses() -> Vec<String> {
    let idents = kem_idents();
    let mut v: Vec<String> = scan()
        .uses
        .iter()
        .filter(|(_, _, _, leaves, in_macro)| {
            *in_macro
                || leaves.iter().any(|l| {
                    leaf_names_kem(&idents, l)
                        || leaf_reaches_module(l)
                        || leaf_names_published(l)
                        || l.path.first().is_some_and(|p| p == "hiss")
                })
        })
        .map(|(m, stmt, hidden, _, _)| {
            let h = if *hidden { "#[doc(hidden)] " } else { "" };
            format!("{m}: {h}{stmt}")
        })
        .collect();
    v.sort();
    v
}

fn listed_macros() -> Vec<String> {
    let mut v: Vec<String> = scan().macros.iter().map(|(n, _)| format!("{n}!")).collect();
    v.sort();
    v
}

fn listed_members() -> Vec<String> {
    let sc = scan();
    let mut v: Vec<String> = sc
        .items
        .iter()
        .filter(|it| {
            it.owner
                .as_deref()
                .is_some_and(|o| PUBLISHED_TYPES.contains(&o))
        })
        .map(|it| it.label.clone())
        .collect();
    for d in &sc.defs {
        for (var, _) in &d.variants {
            v.push(format!("variant {}::{var}", d.name));
        }
    }
    v.extend(sc.trait_items.iter().map(|(l, _)| l.clone()));
    v.sort();
    v
}

fn listed_trait_impls() -> Vec<String> {
    let sc = scan();
    let mut v: Vec<String> = Vec::new();
    for m in &sc.impls {
        let Some(tr) = &m.trait_name else { continue };
        if PUBLISHED_TYPES.contains(&m.self_base.as_str()) {
            v.push(format!("{}: {tr}", m.self_base));
        } else if let Some(p) = m
            .names
            .iter()
            .find(|n| PUBLISHED_TYPES.contains(&n.as_str()))
        {
            // A published type in the trait's arguments or an associated
            // type: a conversion to or from it, or a `Target` of it.
            v.push(format!("{}: {tr} (names {p})", m.self_base));
        }
        // The published trait's seal is the `Sealed` written in its module.
        if tr == PUBLISHED_TRAIT || (tr == "Sealed" && m.in_kem) {
            v.push(format!("{tr} for {}", m.self_text));
        }
    }
    for def in &sc.defs {
        for d in &def.derives {
            v.push(format!("{}: {d} (derive)", def.name));
        }
    }
    v.sort();
    v
}

fn listed_kem_modules() -> Vec<String> {
    let mut v: Vec<String> = scan()
        .mods
        .iter()
        .filter(|(m, _)| is_kem_module(m.rsplit("::").next().unwrap_or(m)))
        .map(|(m, vis)| format!("{vis} mod {m}").trim_start().to_string())
        .collect();
    v.sort();
    v
}

fn listed_kem_pub_items() -> Vec<String> {
    let idents = kem_idents();
    let mut v: Vec<String> = scan()
        .items
        .iter()
        .filter(|it| {
            let lower = it.name.to_ascii_lowercase();
            it.in_kem
                || it.from_macro
                || lower.contains("kem")
                || lower.contains("frag")
                || it.header_idents.iter().any(|x| names_kem(&idents, x))
        })
        .map(|it| it.label.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Every pub KEM item with whether it is `#[doc(hidden)]`.
fn hidden_and_shown() -> (Vec<String>, Vec<String>) {
    let sc = scan();
    let idents = kem_idents();
    let mut all: BTreeMap<String, bool> = BTreeMap::new();
    for (n, h) in &sc.macros {
        all.insert(format!("macro {n}!"), *h);
    }
    for (m, _, h, leaves, _) in &sc.uses {
        for l in leaves.iter().filter(|l| leaf_names_kem(&idents, l)) {
            let last = l.alias.clone().unwrap_or_else(|| l.path.join("::"));
            let name = last.rsplit("::").next().unwrap_or(&last).to_string();
            all.insert(format!("re-export {m}::{name}"), *h);
        }
    }
    let kem_items: BTreeSet<String> = listed_kem_pub_items().into_iter().collect();
    for it in &sc.items {
        let published_member = it
            .owner
            .as_deref()
            .is_some_and(|o| PUBLISHED_TYPES.contains(&o));
        if published_member || kem_items.contains(&it.label) {
            all.insert(it.label.clone(), it.hidden);
        }
    }
    for d in &sc.defs {
        all.insert(d.label.clone(), d.hidden);
        for (var, vh) in &d.variants {
            all.insert(format!("variant {}::{var}", d.name), *vh);
        }
    }
    for (l, h) in &sc.trait_items {
        all.insert(l.clone(), *h);
    }
    let hidden = all
        .iter()
        .filter(|(_, h)| **h)
        .map(|(l, _)| l.clone())
        .collect();
    let shown = all
        .iter()
        .filter(|(_, h)| !**h)
        .map(|(l, _)| l.clone())
        .collect();
    (hidden, shown)
}

/// Compares a list with its pin; on a difference, names what was added and
/// what went missing, then prints the whole list as written here.
fn pin(what: &str, actual: Vec<String>, expected: &[&str]) {
    let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    expected.sort();
    if actual != expected {
        let added: Vec<_> = actual.iter().filter(|a| !expected.contains(a)).collect();
        let missing: Vec<_> = expected.iter().filter(|e| !actual.contains(e)).collect();
        let mut listing = String::new();
        for a in &actual {
            listing.push_str(&format!("        {a:?},\n"));
        }
        panic!(
            "{what}: the list changed.\n  not pinned: {added:#?}\n  pinned, gone: {missing:#?}\n  \
             the whole list now ({} entries):\n{listing}",
            actual.len()
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The tests
// ═══════════════════════════════════════════════════════════════════════

/// Every `#[macro_export]` macro in the crate, the DH family's included: a
/// new exported macro anywhere is a new crate-root name.
#[test]
fn every_exported_macro_is_pinned() {
    pin(
        "#[macro_export] macros",
        listed_macros(),
        &[
            "__channel_complete!",
            "__channel_impl!",
            "__channel_write_msg1!",
            "__first_contact_impl!",
            "__kem_channel_impl!",
            "__kem_complete!",
            "__kem_handshake_impl!",
            "__kem_write_msg1!",
            "channel!",
            "channel_psk!",
            "first_contact_channel!",
            "kem_channel!",
            "kem_channel_psk!",
        ],
    );
}

/// Every `pub use` that reaches a KEM item, by name, through a KEM-only
/// module, by a glob, by a module re-export, or from inside a macro body.
#[test]
fn every_public_use_reaching_the_kem_family_is_pinned() {
    pin(
        "pub use statements reaching the KEM family",
        listed_uses(),
        &[
            "crate: pub use hiss::noise::SessionId;",
            "crate: pub use hiss;",
            "crate::constants: #[doc(hidden)] pub use self::kem::{INIT_FRAG_OVERHEAD, RESP_FRAG_OVERHEAD};",
            "crate::constants: pub use self::kem::{INIT_FRAG_HEADER_LEN, PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN};",
            "crate::identity: pub use self::kem::{SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider};",
            "crate::packet: #[doc(hidden)] pub use self::fragment::{chunk_len, frag_count};",
            "crate::packet: #[doc(hidden)] pub use self::kem_suite::KemChannel;",
            "crate::packet: #[doc(hidden)] pub use self::suite::KemOnlyOf;",
            "crate::prelude: pub use crate::shell::{BiStream, Claimed, Connecting, Connection, Endpoint, EndpointBuilder, Intro, Notification, Proven, RecvStream, SendStream, };",
            "crate::prelude: pub use hiss::noise::{AesGcm, Blake2b, Blake2s, ChaChaPoly, MlKem768, MlKem1024, P256, P384, P521, Sha256, Sha384, Sha512, X448, X25519, };",
            "crate::prelude: pub use hiss::psk::Psk;",
            "crate::shell: pub use self::kem_accept::{Answering, UnconfirmedError};",
            "crate::shell: pub use self::staged::{CheckedClaim, Claimed, Intro, Proven, ReadIdentityError};",
            "crate::shell::staged: pub use self::kem::CheckedClaim;",
        ],
    );
}

/// The `pub` members of the published KEM types, from inherent impls in any
/// file, with their fields, variants and the published trait's items.
#[test]
fn the_published_kem_types_have_exactly_these_members() {
    pin(
        "members of the published KEM types",
        listed_members(),
        &[
            "fn CheckedClaim::answer",
            "fn CheckedClaim::claimed_static",
            "fn CheckedClaim::claimed_timestamp",
            "fn Claimed::authenticate",
            "fn Claimed::authenticate_with",
            "fn Claimed::check_claim",
            "fn Claimed::check_claim_with",
            "fn Claimed::claimed_static",
            "fn SoftwareKem::decapsulate",
            "fn SoftwareKem::encapsulate",
            "fn SoftwareKem::generate_ephemeral",
            "fn SoftwareKem::generate_static",
            "fn SoftwareKem::public",
            "fn SoftwareKemIdentity::generate",
            "type SoftwareKem::Key",
            "variant UnconfirmedError::NeverConfirmed",
        ],
    );
}

/// The traits the published KEM types implement, written or derived, and
/// what may implement the sealed `SoftwareKem`.
#[test]
fn the_published_kem_types_implement_exactly_these_traits() {
    pin(
        "trait impls of the published KEM types",
        listed_trait_impls(),
        &[
            "Answering: Debug",
            "Answering: Drop",
            "Answering: Future",
            "CheckedClaim: Debug",
            "CheckedClaim: Drop",
            "Claimed: Debug",
            "Claimed: Drop",
            "Sealed for hiss::noise::MlKem1024",
            "Sealed for hiss::noise::MlKem768",
            "SoftwareKem for $marker",
            "SoftwareKemIdentity: Debug",
            "SoftwareKemIdentity: Identity",
            "SoftwareKemProvider: CryptoKeyProvider",
            "SoftwareKemProvider: Debug",
            "SoftwareKemProvider: KemProvider",
            "UnconfirmedError: Clone (derive)",
            "UnconfirmedError: Copy (derive)",
            "UnconfirmedError: Debug (derive)",
            "UnconfirmedError: Eq (derive)",
            "UnconfirmedError: Error (derive)",
            "UnconfirmedError: PartialEq (derive)",
            "name: Handshake (names Claimed)",
        ],
    );
}

/// Every KEM-only module keeps its visibility: none is `pub`.
#[test]
fn every_kem_module_keeps_its_visibility() {
    pin(
        "KEM-only module declarations",
        listed_kem_modules(),
        &[
            "mod crate::core::endpoint::kem_rehome",
            "mod crate::core::endpoint::kem_shell_reads",
            "mod crate::core::endpoint::kem_tiebreak",
            "mod crate::shell::driver::kem",
            "mod crate::shell::kem_accept",
            "mod crate::shell::staged::kem",
            "pub(crate) mod crate::constants::kem",
            "pub(crate) mod crate::core::connection::kem_attempt",
            "pub(crate) mod crate::core::endpoint::frag_table",
            "pub(crate) mod crate::core::endpoint::kem_dial",
            "pub(crate) mod crate::core::endpoint::kem_responder",
            "pub(crate) mod crate::core::endpoint::resp_frag_table",
            "pub(crate) mod crate::core::endpoint::unconfirmed",
            "pub(crate) mod crate::identity::kem",
            "pub(crate) mod crate::packet::fragment",
            "pub(crate) mod crate::packet::kem_gate",
            "pub(crate) mod crate::packet::kem_handshake",
            "pub(crate) mod crate::packet::kem_suite",
        ],
    );
}

/// Every item written `pub` that sits in a KEM-only module, has `kem` or
/// `frag` in its name, names a KEM identifier (or an alias of one) in its
/// signature, or takes a macro variable there: a type alias or a function
/// handing out a KEM type is a path to it too, and so is a trait or an enum
/// whose items or variants do, or a macro-built item whose type the
/// caller chooses (both suite stamps' `$name` structs are listed). Inside a
/// KEM-only module an item is listed even where the module keeps it
/// private: the crate writes `pub(crate)` there, so a bare `pub` is the
/// first half of a leak.
#[test]
fn every_public_item_naming_the_kem_family_is_pinned() {
    pin(
        "pub items naming the KEM family",
        listed_kem_pub_items(),
        &[
            "const crate::constants::kem::INIT_FRAG_HEADER_LEN",
            "const crate::constants::kem::INIT_FRAG_OVERHEAD",
            "const crate::constants::kem::PKT_INIT_FRAG",
            "const crate::constants::kem::PKT_RESP_FRAG",
            "const crate::constants::kem::RESP_FRAG_HEADER_LEN",
            "const crate::constants::kem::RESP_FRAG_OVERHEAD",
            "enum crate::shell::kem_accept::UnconfirmedError",
            "fn CheckedClaim::answer",
            "fn CheckedClaim::claimed_static",
            "fn CheckedClaim::claimed_timestamp",
            "fn Claimed::check_claim",
            "fn Claimed::check_claim_with",
            "fn Claimed::claimed_static",
            "fn SoftwareKemIdentity::generate",
            "fn crate::packet::fragment::chunk_len",
            "fn crate::packet::fragment::frag_count",
            "struct crate::first_contact::suite::$name",
            "struct crate::identity::kem::SoftwareKemIdentity",
            "struct crate::identity::kem::SoftwareKemProvider",
            "enum crate::packet::handshake::ByFamily",
            "struct crate::packet::kem_suite::$name",
            "struct crate::packet::suite::$name",
            "trait crate::packet::handshake::Handshake",
            "trait crate::packet::handshake::HandshakeSteps",
            "struct crate::shell::kem_accept::Answering",
            "struct crate::shell::staged::kem::CheckedClaim",
            "trait crate::identity::kem::SoftwareKem",
            "trait crate::identity::kem::sealed::Sealed",
            "trait crate::packet::kem_suite::KemChannel",
            "type crate::packet::suite::KemOnlyOf",
        ],
    );
}

/// Which pub KEM items carry `#[doc(hidden)]`, as written on each definition
/// and each re-export (a definition's own attribute hides it at every path;
/// a re-export's hides that path only), and which do not.
#[test]
fn exactly_these_kem_items_are_doc_hidden() {
    let (hidden, shown) = hidden_and_shown();
    pin(
        "#[doc(hidden)] KEM items",
        hidden,
        &[
            "enum crate::packet::handshake::ByFamily",
            "fn SoftwareKem::decapsulate",
            "fn SoftwareKem::encapsulate",
            "fn SoftwareKem::generate_ephemeral",
            "fn SoftwareKem::generate_static",
            "fn SoftwareKem::public",
            "fn crate::packet::fragment::chunk_len",
            "fn crate::packet::fragment::frag_count",
            "macro __channel_complete!",
            "macro __channel_impl!",
            "macro __channel_write_msg1!",
            "macro __first_contact_impl!",
            "macro __kem_channel_impl!",
            "macro __kem_complete!",
            "macro __kem_handshake_impl!",
            "macro __kem_write_msg1!",
            "re-export crate::constants::INIT_FRAG_OVERHEAD",
            "re-export crate::constants::RESP_FRAG_OVERHEAD",
            "re-export crate::packet::KemChannel",
            "re-export crate::packet::KemOnlyOf",
            "re-export crate::packet::chunk_len",
            "re-export crate::packet::frag_count",
            "trait crate::packet::kem_suite::KemChannel",
            "type SoftwareKem::Key",
            "type crate::packet::suite::KemOnlyOf",
        ],
    );
    pin(
        "KEM items without #[doc(hidden)]",
        shown,
        &[
            "const crate::constants::kem::INIT_FRAG_HEADER_LEN",
            "const crate::constants::kem::INIT_FRAG_OVERHEAD",
            "const crate::constants::kem::PKT_INIT_FRAG",
            "const crate::constants::kem::PKT_RESP_FRAG",
            "const crate::constants::kem::RESP_FRAG_HEADER_LEN",
            "const crate::constants::kem::RESP_FRAG_OVERHEAD",
            "enum crate::shell::kem_accept::UnconfirmedError",
            "fn CheckedClaim::answer",
            "fn CheckedClaim::claimed_static",
            "fn CheckedClaim::claimed_timestamp",
            "fn Claimed::authenticate",
            "fn Claimed::authenticate_with",
            "fn Claimed::check_claim",
            "fn Claimed::check_claim_with",
            "fn Claimed::claimed_static",
            "fn SoftwareKemIdentity::generate",
            "macro channel!",
            "macro channel_psk!",
            "macro first_contact_channel!",
            "macro kem_channel!",
            "macro kem_channel_psk!",
            "pub enum crate::shell::kem_accept::UnconfirmedError",
            "pub struct crate::identity::kem::SoftwareKemIdentity",
            "pub struct crate::identity::kem::SoftwareKemProvider",
            "pub struct crate::shell::kem_accept::Answering",
            "pub struct crate::shell::staged::Claimed",
            "pub struct crate::shell::staged::kem::CheckedClaim",
            "pub trait crate::identity::kem::SoftwareKem",
            "re-export crate::constants::INIT_FRAG_HEADER_LEN",
            "re-export crate::constants::PKT_INIT_FRAG",
            "re-export crate::constants::PKT_RESP_FRAG",
            "re-export crate::constants::RESP_FRAG_HEADER_LEN",
            "re-export crate::identity::SoftwareKem",
            "re-export crate::identity::SoftwareKemIdentity",
            "re-export crate::identity::SoftwareKemProvider",
            "re-export crate::shell::Answering",
            "re-export crate::shell::CheckedClaim",
            "re-export crate::shell::UnconfirmedError",
            "re-export crate::shell::staged::CheckedClaim",
            "struct crate::first_contact::suite::$name",
            "struct crate::identity::kem::SoftwareKemIdentity",
            "struct crate::identity::kem::SoftwareKemProvider",
            "struct crate::packet::kem_suite::$name",
            "struct crate::packet::suite::$name",
            "struct crate::shell::kem_accept::Answering",
            "struct crate::shell::staged::kem::CheckedClaim",
            "trait crate::identity::kem::SoftwareKem",
            "trait crate::identity::kem::sealed::Sealed",
            "trait crate::packet::handshake::Handshake",
            "trait crate::packet::handshake::HandshakeSteps",
            "variant UnconfirmedError::NeverConfirmed",
        ],
    );
}

/// No non-test source pulls in code the module walk does not read: an
/// `include!` or a `#[path = …]` module would compile a file the lists
/// above never see.
#[test]
fn no_source_is_read_from_outside_the_module_tree() {
    let mut imports = scan().imports.clone();
    imports.sort();
    pin("include! and path attributes", imports, &[]);
}

/// Every invocation of a KEM macro in the crate's own source: a stamp
/// invoked here declares a public KEM suite in this crate, which no list
/// above names (the scan does not expand macros).
#[test]
fn every_kem_macro_invocation_is_pinned() {
    let idents = kem_idents();
    let mut v: Vec<String> = Vec::new();
    for s in sources() {
        let t = &s.toks;
        for i in 0..t.len().saturating_sub(2) {
            if let Some(n) = t[i].ident()
                && t[i + 1].is_punct("!")
                && ["(", "[", "{"].iter().any(|d| t[i + 2].is_punct(d))
                && idents.contains(n)
            {
                v.push(format!("{}: {n}!", s.module_at(i)));
            }
        }
    }
    v.sort();
    pin(
        "KEM macro invocations",
        v,
        &[
            // The two parameter sets.
            "crate::identity::kem: software_kem!",
            "crate::identity::kem: software_kem!",
            // Inside the stamps' bodies, which expand in the caller's crate.
            "crate::packet::kem_suite: __kem_channel_impl!",
            "crate::packet::kem_suite: __kem_channel_impl!",
            "crate::packet::kem_suite: __kem_complete!",
            "crate::packet::kem_suite: __kem_handshake_impl!",
            "crate::packet::kem_suite: __kem_handshake_impl!",
            "crate::packet::kem_suite: __kem_write_msg1!",
        ],
    );
}

/// The scan itself: what a comment, a literal or a test block holds is not
/// read, an item after a test block is, and the test files are skipped.
///
/// Broken: a scan that reads comments or literals (the first four
/// statements below would be listed), that drops everything after a
/// `#[cfg(test)]` block (the last would not), that knows only one spelling
/// of `doc(hidden)`, or that reads no file.
#[test]
fn the_scan_skips_comments_literals_and_test_code_only() {
    let text = r##"
        // pub use crate::shell::Answering as InComment;
        /* pub use crate::shell::Answering as /* nested */ InBlock; */
        const S: &str = "pub use crate::shell::Answering as InString;";
        const R: &str = r#"pub use crate::shell::Answering as InRaw;"#;
        const C: char = '{';
        fn f<'a>(x: &'a u8) -> &'a u8 { x }
        #[cfg(test)]
        mod tests {
            pub use crate::shell::Answering as InTest;
        }
        pub use crate::shell::Answering as AfterTest;
    "##;
    let toks = lex(text);
    braces_balance("sample", &toks);
    let (toks, _) = strip_tests(toks);
    let uses: Vec<String> = (0..toks.len())
        .filter(|&i| toks[i].is_ident("pub") && toks[i + 1].is_ident("use"))
        .map(|i| render(&toks[i..=find_at_depth0(&toks, i, &[";"])]))
        .collect();
    assert_eq!(uses, ["pub use crate::shell::Answering as AfterTest;"]);

    let attrs: Vec<String> = lex(concat!(
        "#[doc(hidden, alias = \"x\")] #[cfg_attr(all(), doc(hidden))] ",
        "#[doc(inline)] #[doc = \"hidden\"] #[cfg_attr(all(), macro_export)]",
    ))
    .iter()
    .filter_map(|t| t.outer_attr().map(str::to_string))
    .collect();
    let hidden: Vec<bool> = attrs.iter().map(|a| is_hidden(a)).collect();
    assert_eq!(hidden, [true, true, false, false, false], "{attrs:?}");
    let paths: Vec<bool> = lex(concat!(
        "#[path = \"a.rs\"] #[cfg_attr(test, path = \"b.rs\")] ",
        "#[doc = \"path = c.rs\"] #[doc(alias = \"path\")]",
    ))
    .iter()
    .filter_map(|t| t.outer_attr().map(is_path_attr))
    .collect();
    assert_eq!(paths, [true, true, false, false]);
    assert!(words(&attrs[4]).any(|w| w == "macro_export"));

    // Broken: a scan that takes only a written `pub`, finds an impl block
    // only at item position, or reads no alias (each is a path to a KEM
    // item that a list above would not show).
    let sample = Source {
        file: "sample".to_string(),
        module: "crate".to_string(),
        toks: lex(concat!(
            "macro_rules! m { ($v:vis) => { $v use crate::shell::Answering as A; }; }\n",
            "id!(impl<I> Answering<I> { pub fn p(&self) {} });\n",
            "type H<I> = super::Answering<I>;\n",
            "use super::UnconfirmedError as E;\n",
        )),
        inline: Vec::new(),
        kem_file: false,
    };
    let t = &sample.toks;
    let at = (0..t.len() - 2)
        .find(|&i| t[i].is_punct("$") && t[i + 1].is_ident("v") && t[i + 2].is_ident("use"));
    assert!(at.is_some_and(|i| pub_at(t, i) == Some(i + 2)));
    let found = impls(&sample, 0);
    assert_eq!(
        found
            .iter()
            .map(|m| m.self_base.as_str())
            .collect::<Vec<_>>(),
        ["Answering"]
    );
    let named: Vec<(String, String)> = aliases(&sample, &found, 0)
        .into_iter()
        .map(|(n, _, target)| (n, target))
        .collect();
    assert_eq!(
        named,
        [
            ("A".to_string(), "Answering".to_string()),
            ("H".to_string(), "Answering".to_string()),
            ("E".to_string(), "UnconfirmedError".to_string()),
        ]
    );

    let read: BTreeSet<&str> = sources().iter().map(|s| s.file.as_str()).collect();
    for file in [
        "src/lib.rs",
        "src/shell/kem_accept.rs",
        "src/testutil/mod.rs",
    ] {
        assert!(read.contains(file), "{file} is read");
    }
    for file in [
        "src/packet/tests_step_trait.rs",
        "src/shell/endpoint/kem_accept_shell_tests.rs",
        "src/testutil/kem.rs",
        "src/doc_kem_names.rs",
    ] {
        assert!(
            !read.contains(file),
            "{file} is a test file and is not read"
        );
    }
}
