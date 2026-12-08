//! Acceptance tests B1-B8 of the family seam in the endpoint core: the
//! KEM refusals a test can reach, the anti-amplification credit per
//! family, every endpoint verb instantiated on a KEM identity, the trace
//! labels the step move must not rename, and the labels on every KEM arm.
//!
//! Written from the slice contract, blind to the implementation. Every
//! test names the broken build it exists to turn red.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;

use hiss::provider::{CryptoKeyProvider, DhProvider};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{Endpoint, IntroId};
use crate::config::Config;
use crate::constants::MAC1_LEN;
use crate::core::EndpointOutput;
use crate::core::connection::AnchorCredit;
use crate::error::{ConnectError, IntroError};
use crate::identity::kem::SoftwareKemIdentity;
use crate::identity::{
    Identity, PrivateKeyOf, PublicKeyOf, SoftwareCurve, SoftwareIdentity, SoftwareKey,
    SoftwareProvider,
};
use crate::packet::{Channel, Mac1Key, ReferenceSuite};
use crate::testutil::Capture;

// ═══════════════════════════════════════════════════════════════════════
// The suites
// ═══════════════════════════════════════════════════════════════════════

mod k768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k768p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b>;
    }
}
mod k1024 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod k1024p {
    crate::packet::kem_suite::kem_channel_psk! {
        pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::AesGcm, hiss::noise::Sha512>;
    }
}
mod x448 {
    crate::channel! {
        pub(crate) Suite<hiss::curve::x448::X448, hiss::noise::cipher::ChaChaPoly, hiss::noise::hash::Blake2b>;
    }
}

use k768::Suite as K768;
use k768p::Suite as K768P;
use k1024::Suite as K1024;
use k1024p::Suite as K1024P;
use x448::Suite as X448Suite;

/// A hand-written KEM-family `Channel` that keeps the classical packet
/// lengths and the datagram defaults (as in A4).
struct HandKem;

impl Channel for HandKem {
    type Family = hiss::curve::Kem;
    type Curve = hiss::noise::MlKem768;
    type Cipher = hiss::noise::ChaChaPoly;
    type Hash = hiss::noise::Blake2b;
    const PROTOCOL_NAME: &'static str = "hand-kem";
    const STATIC_PUBLIC_LEN: usize = 1184;
    const AEAD_TAG_LEN: usize = 16;
    const MSG1_LEN: usize = 3500;
    const MSG2_LEN: usize = 2208;
    const INIT_PACKET_LEN: usize = 196;
    const RESP_PACKET_LEN: usize = 107;
}

// ═══════════════════════════════════════════════════════════════════════
// Fixtures
// ═══════════════════════════════════════════════════════════════════════

type KemId = SoftwareKemIdentity<K768>;
type DhId = SoftwareIdentity<ReferenceSuite>;

fn addr(a: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, a)), 4000 + u16::from(a))
}

fn kem_identity(seed: u8) -> KemId {
    SoftwareKemIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
}

fn dh_identity(seed: u8) -> DhId {
    SoftwareIdentity::generate(ChaCha20Rng::from_seed([seed; 32])).expect("generate")
}

/// Every output up to the terminal `Timeout`, which is not included.
fn drain<I: Identity>(ep: &mut Endpoint<I>) -> Vec<EndpointOutput<I::Suite>> {
    let mut outs = Vec::new();
    for _ in 0..10_000 {
        match ep.poll_output() {
            EndpointOutput::Timeout(_) => return outs,
            other => outs.push(other),
        }
    }
    panic!("poll_output() did not reach the terminal Timeout in 10_000 outputs");
}

/// A real Init: a DH endpoint dials `to` and its one transmit is returned.
fn real_init(now: Instant, to: SocketAddr, to_static: PublicKeyOf<DhId>) -> Vec<u8> {
    let mut dialler = Endpoint::new(now, Config::default(), dh_identity(41), [42u8; 32]);
    let (conn, _connection) = dialler
        .mint_pending(now, to, to_static, ())
        .expect("a DH dial is admitted");
    dialler.start_attempt(now, conn);
    let transmits: Vec<Vec<u8>> = drain(&mut dialler)
        .into_iter()
        .filter_map(|o| match o {
            EndpointOutput::Transmit(t) => Some(t.data),
            _ => None,
        })
        .collect();
    assert_eq!(transmits.len(), 1, "one Init per attempt");
    let init = transmits.into_iter().next().expect("one Init");
    assert_eq!(init.len(), 196, "a classical Init is 196 bytes");
    init
}

// ═══════════════════════════════════════════════════════════════════════
// B1-B3: the reachable refusals, and the credit
// ═══════════════════════════════════════════════════════════════════════

/// B1. "No other output" includes `Install`: with B2, the behavioural pin
/// that a KEM endpoint emits no `Install` from the inputs a test can reach.
/// Broken: the refusal removed; the WARN line removed.
#[test]
fn a_kem_dial_is_refused_locally_with_one_warn_line() {
    let now = Instant::now();
    let mut ep = Endpoint::new(now, Config::default(), kem_identity(1), [3u8; 32]);
    let _ = drain(&mut ep);
    let peer = kem_identity(2);

    let capture = Capture::install();
    let outcome = ep.mint_pending(now, addr(2), peer.public_static().clone(), ());
    assert_eq!(
        outcome.err(),
        Some(ConnectError::Local),
        "the ML-KEM dial is refused locally"
    );
    let outs = drain(&mut ep);
    assert!(
        outs.is_empty(),
        "a refused KEM dial emits nothing but the terminal Timeout: {outs:?}"
    );

    let io = capture.with_target("slither::io");
    assert_eq!(io.len(), 1, "exactly one slither::io event: {io:?}");
    let event = &io[0];
    assert_eq!(event.level, "WARN", "{event:?}");
    assert_eq!(event.field("verb"), Some("connect"), "{event:?}");
    assert_eq!(event.field("stage"), Some("kem dial"), "{event:?}");
    assert_eq!(
        event.message, "the ML-KEM dial is not built yet (slice S6): refused",
        "{event:?}"
    );
}

/// B2. Broken: a KEM gate that admits a classical Init.
#[test]
fn a_kem_endpoint_drops_a_classical_init() {
    let now = Instant::now();
    let kem = kem_identity(5);
    let kem_static = kem.public_static().as_ref().to_vec();
    let mut ep = Endpoint::new(now, Config::default(), kem, [6u8; 32]);
    let _ = drain(&mut ep);

    let dh_peer = dh_identity(7);
    let mut init = real_init(now, addr(5), *dh_peer.public_static());
    let cut = init.len() - MAC1_LEN;
    let tag = Mac1Key::derive(&kem_static).tag(&init[..cut]);
    init[cut..].copy_from_slice(&tag);
    assert_eq!(init.len(), 196, "the Init stays 196 bytes");

    let _disposition = ep.handle_datagram(now, addr(7), &init);
    let outs = drain(&mut ep);
    assert!(
        outs.is_empty(),
        "a KEM endpoint gives a classical Init no output: {outs:?}"
    );
    assert_eq!(
        ep.intro_source(IntroId::from_raw(0)),
        None,
        "nothing was parked"
    );
}

/// B3. The only instantiation of `dh` for a KEM suite. Broken: the
/// `IS_KEM` early return removed (`HandKem` then gives 196/107); a KEM
/// credit taken from `MSG1_LEN` or `MSG2_LEN`.
#[test]
fn the_kem_credit_is_zero_and_the_dh_credit_is_the_packet_lengths() {
    let zero = AnchorCredit { init: 0, resp: 0 };
    let kem = [
        ("K768", AnchorCredit::dh::<K768>()),
        ("K768P", AnchorCredit::dh::<K768P>()),
        ("K1024", AnchorCredit::dh::<K1024>()),
        ("K1024P", AnchorCredit::dh::<K1024P>()),
        ("HandKem", AnchorCredit::dh::<HandKem>()),
    ];
    for (name, credit) in kem {
        assert_eq!(credit, zero, "{name}: a KEM suite is credited nothing");
    }
    assert_eq!(
        AnchorCredit::dh::<ReferenceSuite>(),
        AnchorCredit {
            init: 196,
            resp: 107
        },
        "ReferenceSuite"
    );
    assert_eq!(
        AnchorCredit::dh::<X448Suite>(),
        AnchorCredit {
            init: 178,
            resp: 98
        },
        "X448Suite"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// Source helpers
// ═══════════════════════════════════════════════════════════════════════

/// Each line cut at its first `//` (doc comments included).
fn code_of(src: &str) -> String {
    src.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The byte offset of the first whole-word `token` in `hay`.
fn first_word(hay: &str, token: &str) -> Option<usize> {
    let bytes = hay.as_bytes();
    hay.match_indices(token).map(|(at, _)| at).find(|&at| {
        let end = at + token.len();
        (at == 0 || !is_word_byte(bytes[at - 1]))
            && (end == bytes.len() || !is_word_byte(bytes[end]))
    })
}

/// The text of the braced block opening at the first `{` at or after `from`.
fn braced(code: &str, from: usize, what: &str) -> String {
    let open = from
        + code[from..]
            .find('{')
            .unwrap_or_else(|| panic!("{what} has no body"));
    let mut depth = 0usize;
    for (offset, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return code[open..open + offset + 1].to_string();
                }
            }
            _ => {}
        }
    }
    panic!("{what}'s body never closes")
}

/// The source of `src/core/connection/mod.rs` before its `mod smoke {`
/// line, raw.
fn connection_head(src: &str) -> String {
    let cut = src
        .lines()
        .position(|l| l.trim_start().starts_with("mod smoke {"))
        .expect("src/core/connection/mod.rs: the `mod smoke {` line is absent");
    src.lines().take(cut).collect::<Vec<_>>().join("\n")
}

/// Every `.rs` file under `dir`, with its path relative to the crate root.
fn rust_files(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, root, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            let rel = path
                .strip_prefix(root)
                .expect("under the crate root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// B4-B5: the family is read first
// ═══════════════════════════════════════════════════════════════════════

/// B4. Broken: `dh` keyed on the lengths being `None`, or reading a KEM
/// size.
#[test]
fn the_credit_constructor_reads_the_family_before_any_length() {
    let src = include_str!("../connection/mod.rs");
    let signature = "pub(crate) fn dh<C: crate::packet::Channel>() -> Self {";
    let lines: Vec<&str> = src.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim() == signature)
        .unwrap_or_else(|| panic!("src/core/connection/mod.rs: `{signature}` is absent"));
    let len = lines[start + 1..]
        .iter()
        .position(|l| *l == "    }")
        .expect("`dh` has no closing `    }`");
    let body = code_of(&lines[start..=start + 1 + len].join("\n"));
    assert!(
        body.contains("AnchorCredit") || body.contains("Self {"),
        "the cut is `dh`'s body: {body}"
    );

    assert_eq!(body.matches("IS_KEM").count(), 1, "one family read: {body}");
    let family = body.find("IS_KEM").expect("IS_KEM");
    let init = body
        .find("INIT_DATAGRAM_LEN")
        .unwrap_or_else(|| panic!("`dh` reads INIT_DATAGRAM_LEN: {body}"));
    assert!(
        family < init,
        "the family is read before any length: {body}"
    );
    assert_eq!(body.matches("INIT_DATAGRAM_LEN").count(), 1, "{body}");
    assert_eq!(body.matches("RESP_DATAGRAM_LEN").count(), 1, "{body}");
    for absent in [
        "INIT_PACKET_LEN",
        "RESP_PACKET_LEN",
        "MSG1_LEN",
        "MSG2_LEN",
        "FRAG",
        "CIPHERTEXT",
        "constants::",
    ] {
        assert_eq!(
            body.matches(absent).count(),
            0,
            "`dh` reads `{absent}`: {body}"
        );
    }
}

/// B5. Broken: a refusal keyed on `INIT_DATAGRAM_LEN.is_none()`. B1 cannot
/// tell that apart on a stamped suite: this check is the only killer.
#[test]
fn the_dial_refusal_reads_the_family_first() {
    let code = code_of(include_str!("mod.rs"));
    let at = code
        .find("pub(crate) fn mint_pending(")
        .expect("src/core/endpoint/mod.rs: `pub(crate) fn mint_pending(` is absent");
    let body = braced(&code, at, "mint_pending");
    assert!(
        body.contains("self.statics"),
        "the cut is mint_pending's body: {body}"
    );

    let first_if = first_word(&body, "if").expect("mint_pending has an `if`");
    let condition_end = first_if
        + body[first_if..]
            .find('{')
            .expect("the first `if` has a body");
    let condition = &body[first_if..condition_end];
    assert!(
        condition.contains("IS_KEM"),
        "the first `if` of mint_pending reads the family: `{condition}`"
    );

    let refusal = body
        .find("return Err(ConnectError::Local);")
        .expect("mint_pending returns `Err(ConnectError::Local)`");
    let statics = body.find("self.statics").expect("self.statics");
    assert!(
        refusal < statics,
        "the refusal comes before any state is touched"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// B6: every endpoint verb on a KEM identity
// ═══════════════════════════════════════════════════════════════════════

/// Names every core and shell verb on `Endpoint<SoftwareKemIdentity<K768>>`.
/// Never run: B6 only needs it built. No shell `Proven`, no shell
/// `authenticate`.
fn root(now: Instant, at: SocketAddr) {
    let peer = kem_identity(12);

    let mut ep: Endpoint<KemId> =
        Endpoint::new(now, Config::default(), kem_identity(11), [1u8; 32]);
    let _disposition = ep.handle_datagram(now, at, &[]);
    let id = IntroId::from_raw(0);
    let _ = ep.read_identity(now, id);
    let _ = ep.authenticate(now, id, ());
    let accepted = ep.accept(now, id);
    ep.reject(now, id);
    let minted = ep.mint_pending(now, at, peer.public_static().clone(), ());
    ep.handle_timeout(now);
    let _ = ep.poll_output();
    for (conn, mut connection) in [accepted.ok(), minted.ok()].into_iter().flatten() {
        ep.start_attempt(now, conn);
        connection.handle_datagram(now, at, &[]);
        connection.handle_timeout(now);
        let _ = connection.poll_output();
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let network = crate::testutil::Network::new();
        let shell = crate::shell::Endpoint::<KemId>::builder()
            .identity(kem_identity(13))
            .wire(network.endpoint(at))
            .build();
        let _ = shell.connect(at, peer.public_static().clone());
        if let Some(intro) = shell.accept().await {
            let _ = intro.read_identity().await;
        }
    });
}

/// B6. Broken: any path instantiated for a KEM suite that reads
/// `INIT/RESP_PACKET_LEN`. The killer is the build (E0080), not the run.
#[test]
fn a_kem_identity_instantiates_every_endpoint_verb() {
    let _ = std::hint::black_box(root as fn(Instant, SocketAddr));
}

// ═══════════════════════════════════════════════════════════════════════
// B7: the trace labels keep their names
// ═══════════════════════════════════════════════════════════════════════

/// Which provider call fails.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fail {
    Ephemeral,
    PublicKey,
}

#[derive(Debug)]
struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused by the test provider")
    }
}

impl std::error::Error for Refused {}

/// `SoftwareProvider`, with one call made to fail.
struct FailProvider {
    inner: SoftwareProvider,
    fail: Fail,
}

impl<C: SoftwareCurve> CryptoKeyProvider<C> for FailProvider {
    type Error = Refused;
    type PrivateKey = SoftwareKey<C>;

    fn public_key(&self, key: &SoftwareKey<C>) -> Result<C::PublicKey, Refused> {
        if self.fail == Fail::PublicKey {
            return Err(Refused);
        }
        CryptoKeyProvider::<C>::public_key(&self.inner, key).map_err(|_| Refused)
    }

    fn generate_static_key(&mut self) -> Result<SoftwareKey<C>, Refused> {
        CryptoKeyProvider::<C>::generate_static_key(&mut self.inner).map_err(|_| Refused)
    }

    fn generate_ephemeral_key(&mut self) -> Result<SoftwareKey<C>, Refused> {
        if self.fail == Fail::Ephemeral {
            return Err(Refused);
        }
        CryptoKeyProvider::<C>::generate_ephemeral_key(&mut self.inner).map_err(|_| Refused)
    }
}

impl<C: SoftwareCurve> DhProvider<C> for FailProvider {
    fn dh(&self, key: &SoftwareKey<C>, peer: &C::PublicKey) -> Result<C::SharedSecret, Refused> {
        DhProvider::<C>::dh(&self.inner, key, peer).map_err(|_| Refused)
    }
}

/// A DH identity whose provider fails one call.
struct FailIdentity {
    inner: DhId,
    fail: Fail,
}

impl Identity for FailIdentity {
    type Suite = ReferenceSuite;
    type Provider = FailProvider;
    type Error = <DhId as Identity>::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(FailProvider, PrivateKeyOf<Self>), Self::Error> {
        let (inner, key) = self.inner.open()?;
        Ok((
            FailProvider {
                inner,
                fail: self.fail,
            },
            key,
        ))
    }
}

/// B7a. Broken: the label renamed "HandshakeSteps::write_msg1".
#[test]
fn the_write_msg1_trace_label_keeps_its_name() {
    let now = Instant::now();
    let identity = FailIdentity {
        inner: dh_identity(21),
        fail: Fail::Ephemeral,
    };
    let mut ep = Endpoint::new(now, Config::default(), identity, [22u8; 32]);
    let _ = drain(&mut ep);
    let peer = dh_identity(23);

    let capture = Capture::install();
    let (conn, _connection) = ep
        .mint_pending(now, addr(23), *peer.public_static(), ())
        .expect("a DH dial is admitted");
    ep.start_attempt(now, conn);
    let _ = drain(&mut ep);

    let io = capture.with_target("slither::io");
    let event = io
        .iter()
        .find(|e| e.level == "WARN" && e.field("stage") == Some("Handshake::write_msg1"))
        .unwrap_or_else(|| panic!("no WARN at stage Handshake::write_msg1: {io:?}"));
    assert_eq!(event.field("verb"), Some("connect"), "{event:?}");
    assert_eq!(
        event.message, "msg1 would not write on our static",
        "{event:?}"
    );
}

/// B7b. Broken: the label renamed.
#[test]
fn the_responder_trace_label_keeps_its_name() {
    let now = Instant::now();
    let identity = FailIdentity {
        inner: dh_identity(31),
        fail: Fail::PublicKey,
    };
    let our_static = *identity.public_static();
    let mut ep = Endpoint::new(now, Config::default(), identity, [32u8; 32]);
    let _ = drain(&mut ep);

    let init = real_init(now, addr(31), our_static);
    let _disposition = ep.handle_datagram(now, addr(33), &init);
    let intros: Vec<IntroId> = drain(&mut ep)
        .into_iter()
        .filter_map(|o| match o {
            EndpointOutput::IntroReady(id, _) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(intros.len(), 1, "the real Init parks as one intro");

    let capture = Capture::install();
    let outcome = ep.read_identity(now, intros[0]);
    let _ = drain(&mut ep);
    assert!(
        matches!(outcome, Err(IntroError::Local)),
        "a provider fault on our side is IntroError::Local"
    );

    let io = capture.with_target("slither::io");
    let event = io
        .iter()
        .find(|e| e.level == "WARN" && e.field("stage") == Some("Handshake::responder"))
        .unwrap_or_else(|| panic!("no WARN at stage Handshake::responder: {io:?}"));
    assert_eq!(event.field("verb"), Some("read_identity"), "{event:?}");
    assert_eq!(
        event.message, "the responder machine would not build on our static",
        "{event:?}"
    );
}

/// B7c. Broken: routing.rs's label renamed, which B7b does not reach.
#[test]
fn no_trace_label_names_the_step_trait() {
    let root_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root_dir.join("src"), &root_dir, &mut files);
    let names: Vec<&str> = files.iter().map(|(rel, _)| rel.as_str()).collect();
    for expected in [
        "src/core/endpoint/mod.rs",
        "src/core/endpoint/staged.rs",
        "src/core/endpoint/routing.rs",
    ] {
        assert!(
            names.contains(&expected),
            "the walk of src/ did not reach {expected}: {names:?}"
        );
    }

    // Built by `concat!` so this file's own text holds none of them.
    let write_msg1 = concat!("stage = ", '"', "Handshake::write_msg1", '"');
    let responder = concat!("stage = ", '"', "Handshake::responder", '"');
    let step_trait = concat!('"', "HandshakeSteps", "::");

    let count = |needle: &str, only: Option<&str>| -> usize {
        files
            .iter()
            .filter(|(rel, _)| only.is_none_or(|o| rel == o))
            .map(|(_, text)| code_of(text).matches(needle).count())
            .sum()
    };
    assert_eq!(
        count(write_msg1, Some("src/core/endpoint/mod.rs")),
        1,
        "endpoint/mod.rs"
    );
    assert_eq!(count(write_msg1, None), 1, "all of src/");
    assert_eq!(
        count(responder, Some("src/core/endpoint/staged.rs")),
        1,
        "endpoint/staged.rs"
    );
    assert_eq!(
        count(responder, Some("src/core/endpoint/routing.rs")),
        1,
        "endpoint/routing.rs"
    );
    assert_eq!(count(responder, None), 2, "all of src/");
    assert_eq!(
        count(step_trait, None),
        0,
        "no trace label in src/ names the step trait"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// B8: every KEM arm names its slice, and none panics
// ═══════════════════════════════════════════════════════════════════════

/// B8. Broken: a KEM arm written as `todo!()` or `unreachable!()`.
#[test]
fn every_kem_arm_names_its_slice_and_none_panics() {
    let label = "// KEM arm, built by slice S";
    let files = [
        (
            "src/packet/mod.rs",
            include_str!("../../packet/mod.rs").to_string(),
            2,
        ),
        (
            "src/core/endpoint/mod.rs",
            include_str!("mod.rs").to_string(),
            1,
        ),
        (
            "src/core/endpoint/staged.rs",
            include_str!("staged.rs").to_string(),
            3,
        ),
        (
            "src/core/endpoint/routing.rs",
            include_str!("routing.rs").to_string(),
            3,
        ),
        (
            "src/core/connection/mod.rs",
            connection_head(include_str!("../connection/mod.rs")),
            1,
        ),
    ];
    let mut total = 0;
    for (file, src, expected) in &files {
        let lines: Vec<&str> = src.lines().collect();
        let labels: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains(label))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(labels.len(), *expected, "{file}: KEM arm labels");
        for at in labels {
            let next = code_of(&lines[at + 1..(at + 13).min(lines.len())].join("\n"));
            for panics in [
                "panic!",
                "unreachable!",
                "todo!",
                "unimplemented!",
                ".unwrap(",
                ".expect(",
            ] {
                assert!(
                    !next.contains(panics),
                    "{file}:{}: the KEM arm reaches `{panics}`:\n{next}",
                    at + 1
                );
            }
            total += 1;
        }
    }
    assert_eq!(total, 10, "ten KEM arm labels in all");
}

// ═══════════════════════════════════════════════════════════════════════
// Fail-closed DH credit and the refusal's position
// ═══════════════════════════════════════════════════════════════════════

/// A hand-written DH-family `Channel` that overrides `RESP_DATAGRAM_LEN`
/// to `None` and keeps the `INIT_DATAGRAM_LEN` default: it passes the
/// classical Init gate, so `dh`'s fallback arm is what arms it.
struct HandDhNoResp;

impl Channel for HandDhNoResp {
    type Family = hiss::curve::Dh;
    type Curve = hiss::noise::P256;
    type Cipher = hiss::noise::ChaChaPoly;
    type Hash = hiss::noise::Blake2b;
    const PROTOCOL_NAME: &'static str = "hand-dh-no-resp";
    const STATIC_PUBLIC_LEN: usize = 65;
    const AEAD_TAG_LEN: usize = 16;
    const MSG1_LEN: usize = 158;
    const MSG2_LEN: usize = 81;
    const INIT_PACKET_LEN: usize = 196;
    const RESP_PACKET_LEN: usize = 107;
    const RESP_DATAGRAM_LEN: Option<usize> = None;
}

/// `HandDhNoResp`'s twin: `INIT_DATAGRAM_LEN` overridden to `None`.
struct HandDhNoInit;

impl Channel for HandDhNoInit {
    type Family = hiss::curve::Dh;
    type Curve = hiss::noise::P256;
    type Cipher = hiss::noise::ChaChaPoly;
    type Hash = hiss::noise::Blake2b;
    const PROTOCOL_NAME: &'static str = "hand-dh-no-init";
    const STATIC_PUBLIC_LEN: usize = 65;
    const AEAD_TAG_LEN: usize = 16;
    const MSG1_LEN: usize = 158;
    const MSG2_LEN: usize = 81;
    const INIT_PACKET_LEN: usize = 196;
    const RESP_PACKET_LEN: usize = 107;
    const INIT_DATAGRAM_LEN: Option<usize> = None;
}

/// A DH-family suite with either one-datagram length overridden to `None`
/// is credited nothing, not a guess. Broken: `dh`'s fallback arm credits
/// the packet lengths (or any nonzero amount); B3 cannot see it, because
/// every suite B3 names keeps both defaults.
#[test]
fn a_dh_suite_without_both_datagram_lengths_is_credited_nothing() {
    assert_eq!(
        <HandDhNoResp as Channel>::INIT_DATAGRAM_LEN,
        Some(196),
        "HandDhNoResp keeps the Init default, so the gate admits its Init"
    );
    assert_eq!(<HandDhNoResp as Channel>::RESP_DATAGRAM_LEN, None);
    assert_eq!(<HandDhNoInit as Channel>::INIT_DATAGRAM_LEN, None);
    assert_eq!(<HandDhNoInit as Channel>::RESP_DATAGRAM_LEN, Some(107));
    let zero = AnchorCredit { init: 0, resp: 0 };
    assert_eq!(
        AnchorCredit::dh::<HandDhNoResp>(),
        zero,
        "HandDhNoResp: no Resp datagram length, no credit"
    );
    assert_eq!(
        AnchorCredit::dh::<HandDhNoInit>(),
        zero,
        "HandDhNoInit: no Init datagram length, no credit"
    );
}

/// The refused KEM dial touches no endpoint state: a second dial to the
/// same static is refused for the same reason, not as `AlreadyConnected`.
/// Broken: the refusal moved after the statics entry is written, which
/// B1's verdict, WARN line and empty output do not see (only B5's source
/// order does).
#[test]
fn a_refused_kem_dial_leaves_no_static_entry_behind() {
    let now = Instant::now();
    let mut ep = Endpoint::new(now, Config::default(), kem_identity(11), [13u8; 32]);
    let _ = drain(&mut ep);
    let peer = kem_identity(12);
    for attempt in 1..=2 {
        let outcome = ep.mint_pending(now, addr(12), peer.public_static().clone(), ());
        assert_eq!(
            outcome.err(),
            Some(ConnectError::Local),
            "dial {attempt}: refused locally, with nothing left from an earlier refusal"
        );
        let outs = drain(&mut ep);
        assert!(outs.is_empty(), "dial {attempt}: no output: {outs:?}");
    }
}
