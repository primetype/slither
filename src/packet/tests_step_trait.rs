//! Acceptance tests A1-A9 of the family seam on the packet layer: the
//! family each suite carries, the classical gate's KEM drop, the seven
//! steps on `HandshakeSteps<P>` for both families, and the source fences
//! on the files where the seam's KEM arms live.
//!
//! Written from the slice contract, blind to the implementation. Every
//! test names the broken build it exists to turn red.

use std::any::TypeId;
use std::marker::PhantomData;
use std::num::NonZeroU64;

use hiss::psk::Psk;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{
    ByFamily, Channel, DhOnlyOf, FamilyKind, Handshake, HandshakeSteps, KemOnlyOf, Never,
    ReferenceSuite, SessionKeys, classify,
};
use crate::constants;
use crate::identity::kem::{SoftwareKemIdentity, SoftwareKemProvider};
use crate::identity::{Identity, PskOf, SoftwareIdentity};

// ═══════════════════════════════════════════════════════════════════════
// The suites: the four KEM declarations, and a second DH curve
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
/// lengths and the datagram defaults: the one suite on which a gate keyed
/// on the lengths and a gate keyed on the family disagree.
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

/// The 12 bytes message 1 carries in every run below.
const PAYLOAD: [u8; constants::MSG1_PAYLOAD_LEN] = *b"sg2-step-pin";

/// Associated data of every record sealed below.
const AD: &[u8] = b"sg2 step trait ad";

const INI_SEED: [u8; 32] = [0x11; 32];
const RES_SEED: [u8; 32] = [0x22; 32];

/// The pre-shared key of the PSK suites.
fn psk() -> Psk {
    Psk::from_bytes([9u8; 32])
}

/// A 196-byte datagram typed `PKT_HANDSHAKE_INIT` at `VERSION`, zero
/// elsewhere.
fn init_dgram() -> Vec<u8> {
    let mut d = vec![0u8; 196];
    d[0] = constants::PKT_HANDSHAKE_INIT;
    d[1] = constants::VERSION;
    d
}

/// A 107-byte datagram typed `PKT_HANDSHAKE_RESP` at `VERSION`, zero
/// elsewhere.
fn resp_dgram() -> Vec<u8> {
    let mut d = vec![0u8; 107];
    d[0] = constants::PKT_HANDSHAKE_RESP;
    d[1] = constants::VERSION;
    d
}

/// Compiles only when both arguments name one type.
fn same<T>(_: PhantomData<T>, _: PhantomData<T>) {}

/// Seal `plaintext` through `SessionKeys::seal`: the counter and the record.
fn seal_one<S: Handshake>(seal: &mut S::Seal, plaintext: &[u8]) -> (u64, Vec<u8>) {
    let mut out = vec![0u8; plaintext.len() + <S as Channel>::AEAD_TAG_LEN];
    let (counter, n) = <S as SessionKeys>::seal(seal, AD, plaintext, &mut out).expect("seal");
    out.truncate(n);
    (counter, out)
}

/// Open `record` at `counter` through `SessionKeys::open`.
fn open_one<S: Handshake>(open: &mut S::Open, counter: u64, record: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; record.len()];
    let n = <S as SessionKeys>::open(open, counter, AD, record, &mut out).expect("open");
    out.truncate(n);
    out
}

// ═══════════════════════════════════════════════════════════════════════
// A1-A4: the family, the datagram lengths, the classical gate
// ═══════════════════════════════════════════════════════════════════════

/// A1. Broken: `FamilyKind`'s impls swapped (`IS_KEM` false on `Kem`).
#[test]
fn kem_suites_carry_the_kem_family() {
    same(
        PhantomData::<<K768 as Channel>::Family>,
        PhantomData::<hiss::curve::Kem>,
    );
    same(
        PhantomData::<<K768P as Channel>::Family>,
        PhantomData::<hiss::curve::Kem>,
    );
    same(
        PhantomData::<<K1024 as Channel>::Family>,
        PhantomData::<hiss::curve::Kem>,
    );
    same(
        PhantomData::<<K1024P as Channel>::Family>,
        PhantomData::<hiss::curve::Kem>,
    );
    same(
        PhantomData::<<ReferenceSuite as Channel>::Family>,
        PhantomData::<hiss::curve::Dh>,
    );
    same(
        PhantomData::<<X448Suite as Channel>::Family>,
        PhantomData::<hiss::curve::Dh>,
    );
    assert_eq!(
        [
            <hiss::curve::Kem as FamilyKind>::IS_KEM,
            <hiss::curve::Dh as FamilyKind>::IS_KEM,
        ],
        [true, false],
        "IS_KEM is true on the KEM family and false on the DH family"
    );
}

/// A2. Broken (1): the KEM stamp leaves the defaults, so reading the
/// constant evaluates the `INIT_PACKET_LEN` tripwire and this file does
/// not build. Broken (2): the DH default is `None`.
#[test]
fn datagram_lengths_are_none_on_kem_and_the_packet_lengths_on_dh() {
    let kem = [
        (
            "K768",
            <K768 as Channel>::INIT_DATAGRAM_LEN,
            <K768 as Channel>::RESP_DATAGRAM_LEN,
        ),
        (
            "K768P",
            <K768P as Channel>::INIT_DATAGRAM_LEN,
            <K768P as Channel>::RESP_DATAGRAM_LEN,
        ),
        (
            "K1024",
            <K1024 as Channel>::INIT_DATAGRAM_LEN,
            <K1024 as Channel>::RESP_DATAGRAM_LEN,
        ),
        (
            "K1024P",
            <K1024P as Channel>::INIT_DATAGRAM_LEN,
            <K1024P as Channel>::RESP_DATAGRAM_LEN,
        ),
    ];
    for (name, init, resp) in kem {
        assert_eq!(
            (init, resp),
            (None, None),
            "{name}: a KEM handshake packet is not one datagram"
        );
    }
    assert_eq!(
        (
            <ReferenceSuite as Channel>::INIT_DATAGRAM_LEN,
            <ReferenceSuite as Channel>::RESP_DATAGRAM_LEN,
        ),
        (Some(196), Some(107)),
        "ReferenceSuite keeps the default: its packet lengths"
    );
    assert_eq!(
        (
            <X448Suite as Channel>::INIT_DATAGRAM_LEN,
            <X448Suite as Channel>::RESP_DATAGRAM_LEN,
        ),
        (Some(178), Some(98)),
        "X448Suite keeps the default: its packet lengths"
    );
}

/// A3. The only code that instantiates `classify` for a KEM suite.
/// Broken: a gate reading `C::INIT_PACKET_LEN`, which fails `cargo build`
/// with E0080 (the KEM tripwire); `cargo check` is silent on it.
#[test]
fn classify_drops_classical_handshake_packets_on_kem_suites() {
    let init = init_dgram();
    let resp = resp_dgram();
    assert_eq!((init.len(), resp.len()), (196, 107));
    assert_eq!(
        (
            classify::<ReferenceSuite>(&init).is_some(),
            classify::<ReferenceSuite>(&resp).is_some(),
        ),
        (true, true),
        "control: the DH gate admits both datagrams, so the drops below are the family's"
    );
    let kem = [
        (
            "K768",
            classify::<K768>(&init).is_none(),
            classify::<K768>(&resp).is_none(),
        ),
        (
            "K768P",
            classify::<K768P>(&init).is_none(),
            classify::<K768P>(&resp).is_none(),
        ),
        (
            "K1024",
            classify::<K1024>(&init).is_none(),
            classify::<K1024>(&resp).is_none(),
        ),
        (
            "K1024P",
            classify::<K1024P>(&init).is_none(),
            classify::<K1024P>(&resp).is_none(),
        ),
    ];
    for (name, init_dropped, resp_dropped) in kem {
        assert_eq!(
            (init_dropped, resp_dropped),
            (true, true),
            "{name}: the classical Init and Resp are dropped on a KEM suite"
        );
    }
}

/// A4. Broken: the gate keyed on the lengths being `None` rather than on
/// the family, or the `IS_KEM` check removed from either arm. Stamped KEM
/// suites cannot tell the two apart; `HandKem` can.
#[test]
fn a_kem_family_channel_with_classical_lengths_is_still_gated() {
    assert_eq!(
        (
            <HandKem as Channel>::INIT_DATAGRAM_LEN,
            <HandKem as Channel>::RESP_DATAGRAM_LEN,
        ),
        (Some(196), Some(107)),
        "fixture check: HandKem keeps the datagram defaults, so only the family can drop it"
    );
    let init = init_dgram();
    let resp = resp_dgram();
    assert_eq!((init.len(), resp.len()), (196, 107));
    assert_eq!(
        (
            classify::<HandKem>(&init).is_none(),
            classify::<HandKem>(&resp).is_none(),
        ),
        (true, true),
        "a KEM-family suite drops the classical Init and Resp whatever its lengths"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// A5-A7: the steps on both families, and the family witnesses
// ═══════════════════════════════════════════════════════════════════════

/// One KEM handshake through `<$s as HandshakeSteps<SoftwareKemProvider>>`,
/// split on `$epoch`, then `$records` records sealed in each direction.
/// Written per concrete suite so every step call names the step trait and
/// the provider literally.
macro_rules! kem_run {
    ($name:literal, $s:ty, $psk:expr, $msg1:literal, $msg2:literal, $epoch:literal, $records:literal) => {{
        type S = $s;
        let psk = $psk;
        let epoch = NonZeroU64::new($epoch).expect("non-zero epoch");
        let ini = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(INI_SEED))
            .expect("generate the initiator");
        let res = SoftwareKemIdentity::<S>::generate(ChaCha20Rng::from_seed(RES_SEED))
            .expect("generate the responder");
        let (ini_provider, ini_key) = Identity::open(&ini).expect("open the initiator");
        let (res_provider, res_key) = Identity::open(&res).expect("open the responder");

        let state = <S as HandshakeSteps<SoftwareKemProvider>>::initiator(
            ini_provider,
            constants::PROLOGUE,
            Identity::public_static(&res).clone(),
        );
        let (msg1, sent) =
            <S as HandshakeSteps<SoftwareKemProvider>>::write_msg1(state, ini_key, &psk, &PAYLOAD)
                .expect("write_msg1");
        let responder = <S as HandshakeSteps<SoftwareKemProvider>>::responder(
            res_provider,
            constants::PROLOGUE,
            res_key,
        )
        .expect("responder");
        let (claimed, mid) =
            <S as HandshakeSteps<SoftwareKemProvider>>::read_msg1_intro(responder, &msg1)
                .expect("read_msg1_intro");
        let (payload, read) =
            <S as HandshakeSteps<SoftwareKemProvider>>::complete(mid, &psk).expect("complete");
        let (msg2, end) =
            <S as HandshakeSteps<SoftwareKemProvider>>::write_msg2(read).expect("write_msg2");
        let transport =
            <S as HandshakeSteps<SoftwareKemProvider>>::read_msg2(sent, &msg2).expect("read_msg2");

        assert_eq!(
            (msg1.len(), <S as Channel>::MSG1_LEN),
            ($msg1, $msg1),
            "{}: message 1 is MSG1_LEN bytes",
            $name
        );
        assert_eq!(
            (msg2.len(), <S as Channel>::MSG2_LEN),
            ($msg2, $msg2),
            "{}: message 2 is MSG2_LEN bytes",
            $name
        );
        assert_eq!(
            <S as Handshake>::static_view(&claimed).as_ref(),
            Identity::public_static(&ini).as_ref(),
            "{}: static_view shows the initiator's static",
            $name
        );
        let payload = <S as Handshake>::payload_by_family(payload);
        assert!(
            matches!(payload, ByFamily::Kem(..)),
            "{}: a KEM suite's payload is the Kem arm",
            $name
        );
        assert_eq!(
            payload.unverified(),
            b"sg2-step-pin",
            "{}: the claimed payload is the 12 bytes sent",
            $name
        );
        let pending = match <S as Handshake>::end_by_family(end) {
            ByFamily::Kem(pending, ()) => pending,
            ByFamily::Dh(..) => panic!("{}: a KEM suite's responder end is the Kem arm", $name),
        };

        let (mut res_seal, mut res_open) = <S as Handshake>::into_unverified_halves(pending, epoch);
        let (mut ini_seal, mut ini_open) = <S as Handshake>::into_datagram(transport, epoch);

        for index in 0u64..$records {
            let forward = [b'f', b'0' + index as u8];
            let (counter, record) = seal_one::<S>(&mut ini_seal, &forward);
            assert_eq!(
                counter, index,
                "{}: initiator to responder, counter {index}",
                $name
            );
            assert_eq!(
                open_one::<S>(&mut res_open, counter, &record),
                forward,
                "{}: initiator to responder, record {index} opens to its plaintext",
                $name
            );
            let back = [b'b', b'0' + index as u8];
            let (counter, record) = seal_one::<S>(&mut res_seal, &back);
            assert_eq!(
                counter, index,
                "{}: responder to initiator, counter {index}",
                $name
            );
            assert_eq!(
                open_one::<S>(&mut ini_open, counter, &record),
                back,
                "{}: responder to initiator, record {index} opens to its plaintext",
                $name
            );
        }
    }};
}

/// A5. Broken: the KEM stamp's `into_unverified_halves` built with the
/// wrong epoch (only the epoch leg kills it: counter 0 is in epoch 0 for
/// any size) or with crossed halves; or `static_view` returning another
/// key.
#[test]
fn every_kem_suite_completes_a_handshake_through_the_step_trait() {
    kem_run!("K768", K768, (), 3500, 2208, 1048576, 1);
    kem_run!("K768P", K768P, psk(), 3500, 2208, 1048576, 1);
    kem_run!("K1024", K1024, (), 4748, 3168, 1048576, 1);
    kem_run!("K1024P", K1024P, psk(), 4748, 3168, 1048576, 1);

    // The epoch leg: both ends split on an epoch of one message, three
    // records each way, so counters 1 and 2 sit in epochs 1 and 2.
    kem_run!("K768 epoch 1", K768, (), 3500, 2208, 1, 3);
    kem_run!("K1024P epoch 1", K1024P, psk(), 4748, 3168, 1, 3);
}

/// The one handshake A6 runs, generic over the identity alone: its only
/// bound is `I: Identity`. Splits the responder by its family and
/// round-trips one record; returns message 1's length.
fn hs<I: Identity>(ini: &I, res: &I, psk: &PskOf<I>) -> usize {
    let epoch = NonZeroU64::new(1048576).expect("non-zero epoch");
    let (ini_provider, ini_key) = ini.open().expect("open the initiator");
    let (res_provider, res_key) = res.open().expect("open the responder");

    let state = <I::Suite as HandshakeSteps<I::Provider>>::initiator(
        ini_provider,
        constants::PROLOGUE,
        res.public_static().clone(),
    );
    let (msg1, sent) =
        <I::Suite as HandshakeSteps<I::Provider>>::write_msg1(state, ini_key, psk, &PAYLOAD)
            .expect("write_msg1");
    let responder = <I::Suite as HandshakeSteps<I::Provider>>::responder(
        res_provider,
        constants::PROLOGUE,
        res_key,
    )
    .expect("responder");
    let (claimed, mid) =
        <I::Suite as HandshakeSteps<I::Provider>>::read_msg1_intro(responder, &msg1)
            .expect("read_msg1_intro");
    assert_eq!(
        <I::Suite as Handshake>::static_view(&claimed).as_ref(),
        ini.public_static().as_ref(),
        "static_view shows the initiator's static"
    );
    let (_payload, read) =
        <I::Suite as HandshakeSteps<I::Provider>>::complete(mid, psk).expect("complete");
    let (msg2, end) =
        <I::Suite as HandshakeSteps<I::Provider>>::write_msg2(read).expect("write_msg2");
    let transport =
        <I::Suite as HandshakeSteps<I::Provider>>::read_msg2(sent, &msg2).expect("read_msg2");

    let (_res_seal, mut res_open) = match <I::Suite as Handshake>::end_by_family(end) {
        ByFamily::Dh(t, _) => <I::Suite as Handshake>::into_datagram(t, epoch),
        ByFamily::Kem(p, _) => <I::Suite as Handshake>::into_unverified_halves(p, epoch),
    };
    let (mut ini_seal, _ini_open) = <I::Suite as Handshake>::into_datagram(transport, epoch);
    let (counter, record) = seal_one::<I::Suite>(&mut ini_seal, b"one generic record");
    assert_eq!(
        open_one::<I::Suite>(&mut res_open, counter, &record),
        b"one generic record",
        "the record opens on the responder"
    );
    msg1.len()
}

/// A6. Broken: `Identity::Suite` bounded `Handshake`, or `Provider`
/// bounded `DhProvider`: either way this file does not compile.
#[test]
fn one_generic_handshake_runs_on_both_families() {
    let dh_ini = SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed(INI_SEED))
        .expect("generate");
    let dh_res = SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed(RES_SEED))
        .expect("generate");
    assert_eq!(hs(&dh_ini, &dh_res, &()), 174, "ReferenceSuite");

    let k_ini =
        SoftwareKemIdentity::<K768>::generate(ChaCha20Rng::from_seed(INI_SEED)).expect("generate");
    let k_res =
        SoftwareKemIdentity::<K768>::generate(ChaCha20Rng::from_seed(RES_SEED)).expect("generate");
    assert_eq!(
        (hs(&k_ini, &k_res, &()), <K768 as Channel>::MSG1_LEN),
        (3500, 3500),
        "K768"
    );

    let kp_ini = SoftwareKemIdentity::<K1024P>::generate(ChaCha20Rng::from_seed(INI_SEED))
        .expect("generate");
    let kp_res = SoftwareKemIdentity::<K1024P>::generate(ChaCha20Rng::from_seed(RES_SEED))
        .expect("generate");
    assert_eq!(
        (hs(&kp_ini, &kp_res, &psk()), <K1024P as Channel>::MSG1_LEN),
        (4748, 4748),
        "K1024P, with the PSK"
    );
}

/// A7. The witnesses live on the suite's family, read here through the
/// family projection. Broken: the KEM family with `DhOnly = ()`, which
/// makes the DH arm inhabited on every KEM suite; or a stamp whose family
/// is not the one its curve belongs to.
#[test]
fn family_witnesses_are_uninhabited_on_the_other_family() {
    same(
        PhantomData::<<<ReferenceSuite as Channel>::Family as FamilyKind>::DhOnly>,
        PhantomData::<()>,
    );
    same(
        PhantomData::<<<ReferenceSuite as Channel>::Family as FamilyKind>::KemOnly>,
        PhantomData::<Never>,
    );
    same(
        PhantomData::<<ReferenceSuite as Handshake>::Pending>,
        PhantomData::<Never>,
    );

    same(
        PhantomData::<<<K768 as Channel>::Family as FamilyKind>::DhOnly>,
        PhantomData::<Never>,
    );
    same(
        PhantomData::<<<K768 as Channel>::Family as FamilyKind>::KemOnly>,
        PhantomData::<()>,
    );
    same(
        PhantomData::<<<K768P as Channel>::Family as FamilyKind>::DhOnly>,
        PhantomData::<Never>,
    );
    same(
        PhantomData::<<<K768P as Channel>::Family as FamilyKind>::KemOnly>,
        PhantomData::<()>,
    );
    same(
        PhantomData::<<<K1024 as Channel>::Family as FamilyKind>::DhOnly>,
        PhantomData::<Never>,
    );
    same(
        PhantomData::<<<K1024 as Channel>::Family as FamilyKind>::KemOnly>,
        PhantomData::<()>,
    );
    same(
        PhantomData::<<<K1024P as Channel>::Family as FamilyKind>::DhOnly>,
        PhantomData::<Never>,
    );
    same(
        PhantomData::<<<K1024P as Channel>::Family as FamilyKind>::KemOnly>,
        PhantomData::<()>,
    );
}

/// The witnesses as generic code reads them, through the two aliases,
/// checked at run time so that a degenerate family turns this test red
/// with a message rather than the module silently failing elsewhere.
/// Broken: both families answering `()` for both witnesses (every arm of
/// `ByFamily` inhabited on every suite, the defect this shape removes);
/// the two witnesses swapped on either family; or an alias that names
/// something other than the family's witness.
#[test]
fn the_family_alone_decides_which_witness_is_inhabited() {
    fn id<T: 'static>() -> TypeId {
        TypeId::of::<T>()
    }
    let unit = id::<()>();
    let never = id::<Never>();
    assert_ne!(unit, never, "the two witness types must differ");

    // The families themselves.
    assert_eq!(
        id::<<hiss::curve::Dh as FamilyKind>::DhOnly>(),
        unit,
        "Dh: DhOnly"
    );
    assert_eq!(
        id::<<hiss::curve::Dh as FamilyKind>::KemOnly>(),
        never,
        "Dh: KemOnly"
    );
    assert_eq!(
        id::<<hiss::curve::Kem as FamilyKind>::DhOnly>(),
        never,
        "Kem: DhOnly"
    );
    assert_eq!(
        id::<<hiss::curve::Kem as FamilyKind>::KemOnly>(),
        unit,
        "Kem: KemOnly"
    );

    // Two DH stamps on two curves and every KEM stamp, through the
    // aliases.
    let rows: [(&str, TypeId, TypeId, TypeId, TypeId); 6] = [
        (
            "ReferenceSuite",
            id::<DhOnlyOf<ReferenceSuite>>(),
            id::<KemOnlyOf<ReferenceSuite>>(),
            unit,
            never,
        ),
        (
            "X448Suite",
            id::<DhOnlyOf<X448Suite>>(),
            id::<KemOnlyOf<X448Suite>>(),
            unit,
            never,
        ),
        (
            "K768",
            id::<DhOnlyOf<K768>>(),
            id::<KemOnlyOf<K768>>(),
            never,
            unit,
        ),
        (
            "K768P",
            id::<DhOnlyOf<K768P>>(),
            id::<KemOnlyOf<K768P>>(),
            never,
            unit,
        ),
        (
            "K1024",
            id::<DhOnlyOf<K1024>>(),
            id::<KemOnlyOf<K1024>>(),
            never,
            unit,
        ),
        (
            "K1024P",
            id::<DhOnlyOf<K1024P>>(),
            id::<KemOnlyOf<K1024P>>(),
            never,
            unit,
        ),
    ];
    for (suite, dh_only, kem_only, want_dh, want_kem) in rows {
        assert_eq!(dh_only, want_dh, "{suite}: DhOnlyOf");
        assert_eq!(kem_only, want_kem, "{suite}: KemOnlyOf");
        assert_ne!(
            dh_only, kem_only,
            "{suite}: both witnesses one type, so both arms are inhabited or neither is"
        );
    }

    // The aliases are the family projection for every suite, not only
    // for the ones listed above: these compile only if they are.
    fn dh_alias_is_projection<S: Handshake>(
        w: DhOnlyOf<S>,
    ) -> <<S as Channel>::Family as FamilyKind>::DhOnly {
        w
    }
    fn kem_alias_is_projection<S: Handshake>(
        w: KemOnlyOf<S>,
    ) -> <<S as Channel>::Family as FamilyKind>::KemOnly {
        w
    }
    dh_alias_is_projection::<ReferenceSuite>(());
    kem_alias_is_projection::<K768>(());

    // A DH suite's value can be sorted only into the DH arm, and a KEM
    // suite's only into the KEM arm: these compile only on that shape.
    let dh: ByFamily<ReferenceSuite, u8, u16> = ByFamily::Dh(1, ());
    let kem: ByFamily<K768, u8, u16> = ByFamily::Kem(2, ());
    assert!(matches!(dh, ByFamily::Dh(1, ())));
    assert!(matches!(kem, ByFamily::Kem(2, ())));
}

// ═══════════════════════════════════════════════════════════════════════
// A8-A9: source fences
// ═══════════════════════════════════════════════════════════════════════

/// Each line cut at its first `//` (doc comments included), so prose that
/// quotes a rule cannot trip the fence enforcing it.
fn code_of(src: &str) -> String {
    src.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Byte offsets of the whole-word occurrences of `token` in `hay`.
fn word_positions(hay: &str, token: &str) -> Vec<usize> {
    let bytes = hay.as_bytes();
    hay.match_indices(token)
        .map(|(at, _)| at)
        .filter(|&at| {
            let before = at == 0 || !is_word_byte(bytes[at - 1]);
            let end = at + token.len();
            let after = end == bytes.len() || !is_word_byte(bytes[end]);
            before && after
        })
        .collect()
}

/// Whole-word occurrences of `token`: `DatagramSend` is not a `Send`.
fn count_words(hay: &str, token: &str) -> usize {
    word_positions(hay, token).len()
}

/// Calls of `name`: the whole word followed by optional whitespace and `(`.
fn count_calls(hay: &str, name: &str) -> usize {
    word_positions(hay, name)
        .into_iter()
        .filter(|&at| hay[at + name.len()..].trim_start().starts_with('('))
        .count()
}

/// The text from `anchor` (whole word at its end) through the brace that
/// closes the first `{` after it.
fn block<'a>(code: &'a str, anchor: &str, file: &str) -> &'a str {
    let start = code
        .match_indices(anchor)
        .map(|(at, _)| at)
        .find(|&at| {
            let end = at + anchor.len();
            end == code.len() || !is_word_byte(code.as_bytes()[end])
        })
        .unwrap_or_else(|| panic!("{file}: `{anchor}` is absent"));
    let open = start
        + code[start..]
            .find('{')
            .unwrap_or_else(|| panic!("{file}: `{anchor}` has no body"));
    let mut depth = 0usize;
    for (offset, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[start..open + offset + 1];
                }
            }
            _ => {}
        }
    }
    panic!("{file}: `{anchor}`'s body never closes")
}

/// The code of `src/core/connection/mod.rs` before its `mod smoke {` line.
fn connection_core(src: &str) -> String {
    let cut = src
        .lines()
        .position(|l| l.trim_start().starts_with("mod smoke {"))
        .expect("src/core/connection/mod.rs: the `mod smoke {` line is absent");
    let head = src.lines().take(cut).collect::<Vec<_>>().join("\n");
    code_of(&head)
}

/// A8. Ruling 291's rule, for the files where the seam places KEM claim
/// handling: nothing in them confirms, vouches for or releases a claim.
/// Broken: a KEM arm that binds the claim, or releases it with
/// `.into_unverified()`.
#[test]
fn new_seam_files_release_no_claim() {
    let files = [
        (
            "src/packet/handshake.rs",
            code_of(include_str!("handshake.rs")),
            "pub trait HandshakeSteps",
        ),
        (
            "src/packet/suite.rs",
            code_of(include_str!("suite.rs")),
            "pub trait Channel",
        ),
        (
            "src/packet/mod.rs",
            code_of(include_str!("mod.rs")),
            "fn classify",
        ),
        (
            "src/core/endpoint/mod.rs",
            code_of(include_str!("../core/endpoint/mod.rs")),
            "fn mint_pending",
        ),
        (
            "src/core/endpoint/staged.rs",
            code_of(include_str!("../core/endpoint/staged.rs")),
            "fn read_identity",
        ),
        (
            "src/core/endpoint/routing.rs",
            code_of(include_str!("../core/endpoint/routing.rs")),
            "ByFamily::Kem(",
        ),
        (
            "src/core/connection/mod.rs",
            connection_core(include_str!("../core/connection/mod.rs")),
            "fn dh<",
        ),
    ];
    for (file, code, anchor) in &files {
        assert!(
            code.contains(anchor),
            "{file}: the scan did not find `{anchor}`, so it would pass on an empty file"
        );
        for verb in ["confirm", "vouch", "remote_static"] {
            assert_eq!(
                count_calls(code, verb),
                0,
                "{file}: `{verb}(` is called; ruling 291 keeps claims unconfirmed here"
            );
        }
        assert_eq!(
            count_words(code, "into_unverified"),
            0,
            "{file}: `into_unverified` releases a claim"
        );
    }
    for (file, code, _) in &files[4..6] {
        assert_eq!(
            code.matches("ByFamily::Kem(").count(),
            3,
            "{file}: three KEM arms"
        );
        assert_eq!(
            code.matches("ByFamily::Kem(..)").count(),
            3,
            "{file}: every KEM arm is written `ByFamily::Kem(..)`: the KEM value is never bound"
        );
    }
}

/// A9. Broken: `+ Send` added to `HandshakeSteps<P>` or to `P`, or to any
/// item of the family seam.
#[test]
fn no_send_or_sync_bound_on_the_family_seam() {
    let suite = code_of(include_str!("suite.rs"));
    let handshake = code_of(include_str!("handshake.rs"));
    let kem_suite = code_of(include_str!("kem_suite.rs"));

    let blocks = [
        (
            "src/packet/suite.rs",
            block(&suite, "pub trait Channel", "src/packet/suite.rs"),
            vec!["type Family"],
        ),
        (
            "src/packet/suite.rs",
            block(&suite, "pub trait FamilyKind", "src/packet/suite.rs"),
            vec!["const IS_KEM", "type DhOnly", "type KemOnly"],
        ),
        (
            "src/packet/handshake.rs",
            block(&handshake, "pub enum ByFamily", "src/packet/handshake.rs"),
            vec!["Dh(", "Kem("],
        ),
        (
            "src/packet/handshake.rs",
            block(
                &handshake,
                "pub trait HandshakeSteps",
                "src/packet/handshake.rs",
            ),
            vec!["fn read_msg1_intro"],
        ),
    ];
    for (file, text, anchors) in &blocks {
        for anchor in anchors {
            assert!(
                text.contains(anchor),
                "{file}: the scanned block lacks `{anchor}`, so the scan is not of the item it names"
            );
        }
        for word in ["Send", "Sync"] {
            assert_eq!(
                count_words(text, word),
                0,
                "{file}: `{word}` in the family seam's block:\n{text}"
            );
        }
    }

    // The two stamps' `HandshakeSteps` impl headers: from the `impl` that
    // opens each through the `{` that ends it.
    for (file, code) in [
        ("src/packet/suite.rs", &suite),
        ("src/packet/kem_suite.rs", &kem_suite),
    ] {
        let anchor = "HandshakeSteps<P> for $name";
        let sites: Vec<usize> = code.match_indices(anchor).map(|(at, _)| at).collect();
        assert!(
            !sites.is_empty(),
            "{file}: no `{anchor}` header, so the scan would pass on nothing"
        );
        for at in sites {
            let from = code[..at]
                .rfind("impl")
                .unwrap_or_else(|| panic!("{file}: `{anchor}` has no `impl` before it"));
            let to = at
                + code[at..]
                    .find('{')
                    .unwrap_or_else(|| panic!("{file}: `{anchor}` has no body"));
            let header = &code[from..to];
            for word in ["Send", "Sync"] {
                assert_eq!(
                    count_words(header, word),
                    0,
                    "{file}: `{word}` in the stamp's step impl header: {header}"
                );
            }
        }
    }
}

/// Declarations of the associated type `name`: the whole word directly
/// after the keyword `type`, whatever follows (`:` in a trait, `=` in an
/// impl).
fn count_type_decls(hay: &str, name: &str) -> usize {
    word_positions(hay, name)
        .into_iter()
        .filter(|&at| {
            let before = hay[..at].trim_end();
            before.ends_with("type")
                && before
                    .len()
                    .checked_sub(5)
                    .is_none_or(|i| !is_word_byte(before.as_bytes()[i]))
        })
        .count()
}

/// The family witnesses are declared on the sealed family trait and
/// nowhere else: not on `Handshake`, and not by either stamp. Broken:
/// `Handshake` keeping `type DhOnly` / `type KemOnly` (a hand-written
/// suite outside the crate can then set both to `()` and answer the KEM
/// arm on a DH suite); a stamp still setting them; or `FamilyKind`
/// without them.
#[test]
fn the_witnesses_are_declared_on_the_family_alone() {
    let handshake = code_of(include_str!("handshake.rs"));
    let suite = code_of(include_str!("suite.rs"));
    let kem_suite = code_of(include_str!("kem_suite.rs"));

    // `Handshake` declares neither witness.
    let trait_handshake = block(&handshake, "pub trait Handshake", "src/packet/handshake.rs");
    for anchor in [
        "type Pending",
        "type ResponderEnd",
        "fn end_by_family(",
        "fn into_unverified_halves(",
    ] {
        assert!(
            trait_handshake.contains(anchor),
            "src/packet/handshake.rs: the scanned `Handshake` block lacks `{anchor}`, so the scan is not of that trait"
        );
    }
    for name in ["DhOnly", "KemOnly"] {
        assert_eq!(
            count_type_decls(trait_handshake, name),
            0,
            "src/packet/handshake.rs: `Handshake` still declares `type {name}`"
        );
    }

    // `FamilyKind` declares each exactly once.
    let trait_family = block(&suite, "pub trait FamilyKind", "src/packet/suite.rs");
    assert!(
        trait_family.contains("const IS_KEM"),
        "src/packet/suite.rs: the scanned `FamilyKind` block lacks `const IS_KEM`"
    );
    for name in ["DhOnly", "KemOnly"] {
        assert_eq!(
            count_type_decls(trait_family, name),
            1,
            "src/packet/suite.rs: `FamilyKind` must declare `type {name}` once"
        );
    }

    // Each family's impl sets each exactly once; outside those two impls
    // and the trait, neither stamp sets either.
    let mut rest = suite.clone();
    for family in ["Dh", "Kem"] {
        let anchor = format!("impl FamilyKind for hiss::curve::{family}");
        let imp = block(&suite, &anchor, "src/packet/suite.rs");
        for name in ["DhOnly", "KemOnly"] {
            assert_eq!(
                count_type_decls(imp, name),
                1,
                "src/packet/suite.rs: `{anchor}` must set `type {name}` once"
            );
        }
        assert_eq!(rest.matches(imp).count(), 1, "{anchor}: one block");
        rest = rest.replacen(imp, "", 1);
    }
    assert_eq!(
        rest.matches(trait_family).count(),
        1,
        "FamilyKind: one block"
    );
    rest = rest.replacen(trait_family, "", 1);

    let stamp_header = "impl $crate::packet::Handshake for $name";
    for (file, code) in [
        ("src/packet/suite.rs", &rest),
        ("src/packet/kem_suite.rs", &kem_suite),
    ] {
        assert_eq!(
            code.matches(stamp_header).count(),
            1,
            "{file}: the stamp's `{stamp_header}` is not where the scan expects it, so it would pass on nothing"
        );
        for name in ["DhOnly", "KemOnly"] {
            assert_eq!(
                count_type_decls(code, name),
                0,
                "{file}: `type {name}` is declared outside the family trait and its two impls"
            );
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// The seam's visibility: hidden items stay hidden, KEM items stay private
// ═══════════════════════════════════════════════════════════════════════

/// The sentence every doc-hidden seam item's doc carries.
const NOT_PUBLIC_API: &str = "Not public API: may change until the KEM publication slice.";

/// The attribute and doc lines directly above the one line of `src` whose
/// trimmed text starts with `anchor`, nearest first.
fn attributes_above<'a>(src: &'a str, anchor: &str, file: &str) -> Vec<&'a str> {
    let lines: Vec<&str> = src.lines().collect();
    let sites: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with(anchor))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        sites.len(),
        1,
        "{file}: `{anchor}` must start exactly one line, so the fence reads the right item"
    );
    lines[..sites[0]]
        .iter()
        .rev()
        .map(|l| l.trim())
        .take_while(|l| l.starts_with("///") || l.starts_with("#["))
        .collect()
}

/// The attribute and doc lines directly above the one `pub use`
/// statement of `src` that names `item` as a whole word, nearest first.
/// A grouped `pub use a::{X, Y};` is one statement naming both.
fn attributes_above_reexport<'a>(src: &'a str, item: &str, file: &str) -> Vec<&'a str> {
    let lines: Vec<&str> = src.lines().collect();
    let code_lines: Vec<String> = lines
        .iter()
        .map(|l| l.find("//").map_or(*l, |at| &l[..at]).to_string())
        .collect();
    let mut sites = Vec::new();
    for (i, line) in code_lines.iter().enumerate() {
        if !line.trim_start().starts_with("pub use ") {
            continue;
        }
        let statement: String = code_lines[i..]
            .iter()
            .scan(false, |done, l| {
                if *done {
                    return None;
                }
                *done = l.contains(';');
                Some(l.as_str())
            })
            .collect::<Vec<_>>()
            .join(" ");
        if count_words(&statement, item) > 0 {
            sites.push(i);
        }
    }
    assert_eq!(
        sites.len(),
        1,
        "{file}: exactly one `pub use` must name `{item}`, so the fence reads the right re-export"
    );
    lines[..sites[0]]
        .iter()
        .rev()
        .map(|l| l.trim())
        .take_while(|l| l.starts_with("///") || l.starts_with("#["))
        .collect()
}

/// Answer 21 ("hidden until publication") for every item of the slice
/// contract's sections 3.1-3.3 that it marks doc-hidden, and for the two
/// witnesses and their aliases now on the family trait: each one keeps
/// `#[doc(hidden)]` and the not-public-API sentence, and each packet-root
/// re-export of a family item keeps `#[doc(hidden)]`. Broken: the
/// attribute or the sentence dropped from any of them. `packet::suite` is
/// a public module, so `slither::packet::suite::FamilyKind` renders even
/// while the packet root's re-export stays hidden; no other gate notices.
#[test]
fn the_seam_items_stay_doc_hidden() {
    let suite = ("src/packet/suite.rs", include_str!("suite.rs"));
    let handshake = ("src/packet/handshake.rs", include_str!("handshake.rs"));
    // Each anchor with the files it may live in; it must start exactly one
    // line across them. The two aliases may sit beside the family trait or
    // beside the other `ByFamily` aliases.
    let items: [(&str, &[(&str, &str)]); 23] = [
        ("pub trait FamilyKind", &[suite]),
        ("type DhOnly: Copy;", &[suite]),
        ("type KemOnly: Copy;", &[suite]),
        ("type Family: FamilyKind;", &[suite]),
        ("const INIT_DATAGRAM_LEN: Option<usize>", &[suite]),
        ("const RESP_DATAGRAM_LEN: Option<usize>", &[suite]),
        ("pub type DhOnlyOf<", &[suite, handshake]),
        ("pub type KemOnlyOf<", &[suite, handshake]),
        ("type Pending;", &[handshake]),
        ("type ClaimedStatic: Clone;", &[handshake]),
        ("type ClaimedPayload;", &[handshake]),
        ("type ResponderEnd;", &[handshake]),
        ("fn static_view(", &[handshake]),
        ("fn static_by_family(", &[handshake]),
        ("fn payload_by_family(", &[handshake]),
        ("fn end_by_family(", &[handshake]),
        ("fn into_unverified_halves(", &[handshake]),
        ("pub enum Never", &[handshake]),
        ("pub enum ByFamily<", &[handshake]),
        ("pub fn unverified(", &[handshake]),
        ("pub type ClaimedStaticByFamily<", &[handshake]),
        ("pub type ClaimedPayloadByFamily<", &[handshake]),
        ("pub type ResponderEndByFamily<", &[handshake]),
    ];
    let mut checked = 0;
    for (anchor, candidates) in items {
        let homes: Vec<(&str, &str)> = candidates
            .iter()
            .copied()
            .filter(|(_, src)| src.lines().any(|l| l.trim_start().starts_with(anchor)))
            .collect();
        assert_eq!(
            homes.len(),
            1,
            "`{anchor}` must be declared in exactly one of {:?}",
            candidates.iter().map(|(f, _)| *f).collect::<Vec<_>>()
        );
        let (file, src) = homes[0];
        let above = attributes_above(src, anchor, file);
        assert!(
            above.contains(&"#[doc(hidden)]"),
            "{file}: `{anchor}` lost #[doc(hidden)]: {above:?}"
        );
        let doc = above
            .iter()
            .rev()
            .filter_map(|l| l.strip_prefix("///"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            doc.contains(NOT_PUBLIC_API),
            "{file}: `{anchor}`'s doc lacks \"{NOT_PUBLIC_API}\": {doc:?}"
        );
        checked += 1;
    }

    // The packet root's re-exports of the family items, in whatever
    // grouping: each named by exactly one `pub use`, under `#[doc(hidden)]`.
    let mut reexports = 0;
    for item in ["FamilyKind", "DhOnlyOf", "KemOnlyOf"] {
        let above = attributes_above_reexport(include_str!("mod.rs"), item, "src/packet/mod.rs");
        assert!(
            above.contains(&"#[doc(hidden)]"),
            "src/packet/mod.rs: the re-export of `{item}` lost #[doc(hidden)]: {above:?}"
        );
        if item == "FamilyKind" {
            checked += 1;
        } else {
            reexports += 1;
        }
    }
    assert_eq!(
        checked, 24,
        "the contract's doc-hidden list with the family witnesses and their aliases, every item"
    );
    assert_eq!(reexports, 2, "the two aliases' re-exports");
}

/// `hay` with every whole-word occurrence of `token` removed.
fn without_word(hay: &str, token: &str) -> String {
    let mut out = String::with_capacity(hay.len());
    let mut from = 0;
    for at in word_positions(hay, token) {
        out.push_str(&hay[from..at]);
        from = at + token.len();
    }
    out.push_str(&hay[from..]);
    out
}

/// "Exactly the published KEM items are exported" (inverted at the
/// publication slice): every module that holds a KEM item stays
/// `pub(crate)`, exactly the six KEM stamp macros are exported (two
/// documented, four hidden helpers), and the only public re-exports that
/// name a KEM item are the listed ones. Broken: `pub mod kem_suite`,
/// `pub mod kem`, a seventh `#[macro_export]`, or any other `pub use` of a
/// KEM item. Only `cargo doc -D warnings` sees the first two, and only
/// while those modules' docs happen to link private items.
///
/// One name is exempt, in `src/packet/mod.rs` only: `KemOnlyOf`, the
/// family's KEM witness. It is defined for every suite of either family
/// (`Never` on a DH suite) and names no KEM type, so it is not a KEM item;
/// everything else in its statement is still scanned.
#[test]
fn no_kem_item_is_exported() {
    let declarations = [
        ("src/packet/mod.rs", include_str!("mod.rs"), "fragment"),
        ("src/packet/mod.rs", include_str!("mod.rs"), "kem_gate"),
        ("src/packet/mod.rs", include_str!("mod.rs"), "kem_handshake"),
        ("src/packet/mod.rs", include_str!("mod.rs"), "kem_suite"),
        ("src/identity.rs", include_str!("../identity.rs"), "kem"),
        (
            "src/testutil/mod.rs",
            include_str!("../testutil/mod.rs"),
            "kem",
        ),
    ];
    for (file, src, module) in declarations {
        let code = code_of(src);
        let declared: Vec<&str> = code
            .lines()
            .map(str::trim)
            .filter(|l| {
                l.split_whitespace()
                    .skip_while(|w| *w != "mod")
                    .nth(1)
                    .is_some_and(|name| name.trim_end_matches([';', '{']) == module)
            })
            .collect();
        assert_eq!(
            declared,
            [format!("pub(crate) mod {module};").as_str()],
            "{file}: module `{module}` is no longer pub(crate)"
        );
    }
    let constants = code_of(include_str!("../constants.rs"));
    assert_eq!(
        constants
            .lines()
            .filter(|l| l.trim_start().contains("mod kem"))
            .map(str::trim)
            .collect::<Vec<_>>(),
        ["pub(crate) mod kem {"],
        "src/constants.rs: module `kem` is no longer pub(crate)"
    );

    for (file, src, exported) in [
        ("src/packet/kem_suite.rs", include_str!("kem_suite.rs"), 6),
        (
            "src/packet/kem_handshake.rs",
            include_str!("kem_handshake.rs"),
            0,
        ),
        ("src/identity/kem.rs", include_str!("../identity/kem.rs"), 0),
    ] {
        assert_eq!(
            code_of(src).matches("macro_export").count(),
            exported,
            "{file}: the set of exported KEM macros changed"
        );
    }
    // The public KEM re-exports, each exactly (the publication slice).
    let published = [
        ("src/packet/mod.rs", "pub use self::kem_suite::KemChannel"),
        (
            "src/identity.rs",
            "pub use self::kem::{SoftwareKem, SoftwareKemIdentity, SoftwareKemProvider}",
        ),
        (
            "src/constants.rs",
            "pub use self::kem::{INIT_FRAG_HEADER_LEN, PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN}",
        ),
        (
            "src/constants.rs",
            "pub use self::kem::{INIT_FRAG_OVERHEAD, RESP_FRAG_OVERHEAD}",
        ),
        (
            "src/prelude.rs",
            "pub use hiss::noise::{\n    AesGcm, Blake2b, Blake2s, ChaChaPoly, MlKem768, MlKem1024, P256, P384, P521, Sha256, Sha384,\n    Sha512, X448, X25519,\n}",
        ),
    ];
    let mut published_seen = 0;

    let roots = [
        ("src/lib.rs", code_of(include_str!("../lib.rs"))),
        ("src/prelude.rs", code_of(include_str!("../prelude.rs"))),
        ("src/packet/mod.rs", code_of(include_str!("mod.rs"))),
        ("src/identity.rs", code_of(include_str!("../identity.rs"))),
        (
            "src/testutil/mod.rs",
            code_of(include_str!("../testutil/mod.rs")),
        ),
        ("src/constants.rs", constants.clone()),
    ];
    let mut reexports = 0;
    for (file, code) in &roots {
        for (at, _) in code.match_indices("pub use ") {
            let statement = &code[at..at + code[at..].find(';').expect("a `use` ends")];
            let scanned = if *file == "src/packet/mod.rs" {
                without_word(statement, "KemOnlyOf")
            } else {
                statement.to_string()
            };
            if published.contains(&(*file, statement)) {
                published_seen += 1;
            } else {
                assert!(
                    !scanned.to_ascii_lowercase().contains("kem"),
                    "{file}: a public re-export names a KEM item: {statement}"
                );
            }
            reexports += 1;
        }
    }
    assert!(
        reexports >= 10,
        "the re-export scan found {reexports} `pub use` statements, so it would pass on nothing"
    );
    assert_eq!(
        published_seen,
        published.len(),
        "every listed public KEM re-export is present, once"
    );
}
