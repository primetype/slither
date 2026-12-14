//! A test identity for the first-contact cores: a seeded software KEM
//! identity whose providers count every KEM call, and whose `open()` and
//! ephemeral key generation fail on demand.
//!
//! A first-contact suite carries no identity of its own: its static key is
//! the static key of an ordinary KEM suite over the same parameter set
//! (FX-10(1)). [`FxTestIdentity<S>`] is therefore an [`Identity`] of a
//! `kem_channel!` suite `S`, and the provider its `open()` hands out serves
//! the first-contact step traits over `S`'s parameter set.
//!
//! Three faults, each armed for the next `n` calls:
//!
//! * [`FxTestIdentity::fail_next_opens`]: `open()` answers [`FxOpenFault`]
//!   (a key that is unavailable, a locked enclave).
//! * [`FxTestIdentity::fail_next_keygens`]: the provider's ephemeral key
//!   generation answers [`FxProviderFault::Keygen`]. Message 1's only
//!   provider operation is that key generation (FX-3(6)), so this is the
//!   fault that fails writing message 1.
//! * Encapsulation and decapsulation faults are the inner counter's
//!   ([`KemCounter::fail_next_encaps`], [`KemCounter::fail_next_decaps`],
//!   through [`FxTestIdentity::counter`]); they surface wrapped in
//!   [`FxProviderFault::Inner`].
//!
//! The counts live in `Rc` and `Cell`, so nothing here is `Send` or `Sync`:
//! a core driven on this identity shows it asks neither of its provider.

use std::cell::Cell;
use std::fmt;
use std::rc::Rc;

use hiss::provider::{CryptoKeyProvider, KemProvider};

use crate::identity::kem::{SoftwareKem, SoftwareKemProvider};
use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use crate::packet::HandshakeSteps;
use crate::packet::kem_handshake::KemHandshake;
use crate::testutil::kem::{CountingKemIdentity, CountingKemProvider, KemCounter};

/// The provider every [`FxTestIdentity`] hands out before the keygen fault
/// wrapper: the counting software provider.
type Counted = CountingKemProvider<SoftwareKemProvider>;

/// The error of [`FxTestIdentity::open`]: an armed open fault fired. Not
/// `Infallible`, so a core's handling of a failed `open()` is reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FxOpenFault;

impl fmt::Display for FxOpenFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected open fault")
    }
}

impl ::core::error::Error for FxOpenFault {}

/// The error of an [`FxTestProvider`]. hiss boxes it into
/// `HandshakeError::Crypto`, from which a test downcasts it.
#[derive(Debug)]
pub(crate) enum FxProviderFault<E> {
    /// An armed ephemeral key generation fault
    /// ([`FxTestIdentity::fail_next_keygens`]).
    Keygen,
    /// The counting provider's own error, an armed encapsulation or
    /// decapsulation fault included.
    Inner(E),
}

impl<E: fmt::Display> fmt::Display for FxProviderFault<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FxProviderFault::Keygen => f.write_str("injected ephemeral key generation fault"),
            FxProviderFault::Inner(e) => write!(f, "counting provider: {e}"),
        }
    }
}

impl<E: ::core::error::Error + 'static> ::core::error::Error for FxProviderFault<E> {
    fn source(&self) -> Option<&(dyn ::core::error::Error + 'static)> {
        match self {
            FxProviderFault::Keygen => None,
            FxProviderFault::Inner(e) => Some(e),
        }
    }
}

/// The provider an [`FxTestIdentity`] hands out: the counting software
/// provider, plus a shared ephemeral key generation fault. `!Send`.
pub(crate) struct FxTestProvider {
    inner: Counted,
    keygen_faults: Rc<Cell<u32>>,
}

impl<C: SoftwareKem> CryptoKeyProvider<C> for FxTestProvider {
    type Error = FxProviderFault<<Counted as CryptoKeyProvider<C>>::Error>;
    type PrivateKey = <Counted as CryptoKeyProvider<C>>::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        CryptoKeyProvider::<C>::public_key(&self.inner, key).map_err(FxProviderFault::Inner)
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        CryptoKeyProvider::<C>::generate_static_key(&mut self.inner).map_err(FxProviderFault::Inner)
    }

    /// An armed keygen fault fails the call without reaching the counting
    /// provider (so the inner counter does not see it); otherwise forwards.
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        let armed = self.keygen_faults.get();
        if armed > 0 {
            self.keygen_faults.set(armed - 1);
            return Err(FxProviderFault::Keygen);
        }
        CryptoKeyProvider::<C>::generate_ephemeral_key(&mut self.inner)
            .map_err(FxProviderFault::Inner)
    }
}

impl<C: SoftwareKem> KemProvider<C> for FxTestProvider {
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        KemProvider::<C>::encapsulate(&mut self.inner, peer).map_err(FxProviderFault::Inner)
    }

    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        KemProvider::<C>::decapsulate(&self.inner, key, ciphertext).map_err(FxProviderFault::Inner)
    }
}

/// A seeded software KEM identity of the `kem_channel!` suite `S` (over
/// `MlKem768` or `MlKem1024`) for the first-contact cores: counts its
/// `open()` calls and every KEM call of its providers, and fails either on
/// demand.
pub(crate) struct FxTestIdentity<S: KemHandshake<Kem: SoftwareKem>> {
    inner: CountingKemIdentity<S>,
    opens: Cell<u64>,
    open_faults: Cell<u32>,
    keygen_faults: Rc<Cell<u32>>,
}

impl<S: KemHandshake<Kem: SoftwareKem>> FxTestIdentity<S> {
    /// The static key and every per-handshake sub-seed derived from `seed`;
    /// no fault armed, every count at zero.
    pub(crate) fn seeded(seed: [u8; 32]) -> Self {
        Self {
            inner: CountingKemIdentity::seeded(seed),
            opens: Cell::new(0),
            open_faults: Cell::new(0),
            keygen_faults: Rc::new(Cell::new(0)),
        }
    }

    /// Calls of `open()` so far, the faulted ones included.
    pub(crate) fn opens(&self) -> u64 {
        self.opens.get()
    }

    /// Fail the next `n` calls of `open()` with [`FxOpenFault`]. Replaces
    /// any armed count.
    pub(crate) fn fail_next_opens(&self, n: u32) {
        self.open_faults.set(n);
    }

    /// Fail the next `n` ephemeral key generations, on every provider this
    /// identity handed out or will hand out, with [`FxProviderFault::Keygen`].
    /// Replaces any armed count.
    pub(crate) fn fail_next_keygens(&self, n: u32) {
        self.keygen_faults.set(n);
    }

    /// The inner counter, shared by every provider handed out: KEM calls,
    /// encapsulations, decapsulations, and the encapsulation and
    /// decapsulation faults.
    pub(crate) fn counter(&self) -> KemCounter {
        self.inner.counter()
    }
}

impl<S> Identity for FxTestIdentity<S>
where
    S: KemHandshake<Kem: SoftwareKem> + HandshakeSteps<FxTestProvider>,
{
    type Suite = S;
    type Provider = FxTestProvider;
    type Error = FxOpenFault;

    /// The static encapsulation key: the key a peer learns from message 2
    /// or message 3.
    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    /// Counted first; an armed open fault then fails the call; otherwise a
    /// fresh provider on the shared counters and the static key handle.
    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        self.opens.set(self.opens.get() + 1);
        let armed = self.open_faults.get();
        if armed > 0 {
            self.open_faults.set(armed - 1);
            return Err(FxOpenFault);
        }
        let (inner, key) = match self.inner.open() {
            Ok(pair) => pair,
            Err(never) => match never {},
        };
        let provider = FxTestProvider {
            inner,
            keygen_faults: Rc::clone(&self.keygen_faults),
        };
        Ok((provider, key))
    }
}

// ═══════════════════════════════════════════════════════════════════════
// Self-test: the identity does what the cores' tests rely on
// ═══════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod self_test {
    use std::num::NonZeroU64;

    use hiss::noise::HandshakeError;
    use hiss::provider::{CryptoKeyProvider, KemProvider};
    use hiss::psk::Psk;

    use super::{FxOpenFault, FxProviderFault, FxTestIdentity, FxTestProvider};
    use crate::constants::{PROLOGUE, REKEY_EPOCH_MSGS};
    use crate::first_contact::{FirstContactSteps, FirstContactSuite};
    use crate::identity::Identity;
    use crate::identity::kem::SoftwareKem;
    use crate::packet::kem_handshake::KemHandshake;
    use crate::testutil::kem::KemFault;

    mod pq768 {
        crate::packet::kem_suite::kem_channel! {
            pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
        }
    }
    mod pq1024 {
        crate::packet::kem_suite::kem_channel! {
            pub(crate) Suite<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
        }
    }
    mod fx768 {
        crate::first_contact_channel! {
            pub(crate) Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
        }
    }
    mod fx1024 {
        crate::first_contact_channel! {
            pub(crate) Fx<hiss::noise::MlKem1024, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
        }
    }

    /// FX-2(4)'s prologue for the context `b"abc"`, written out.
    const PROLOGUE_ABC: [u8; 12] = [
        0x73, 0x6c, 0x69, 0x74, 0x68, 0x65, 0x72, 0x01, 0x03, 0x61, 0x62, 0x63,
    ];

    fn secret() -> Psk {
        Psk::from_bytes([0x5e; 32])
    }

    fn epoch() -> NonZeroU64 {
        NonZeroU64::new(REKEY_EPOCH_MSGS).expect("the epoch length is not zero")
    }

    /// The fixture's own premise: the prologue constant is PROLOGUE, the
    /// length byte, then the context.
    #[test]
    fn the_prologue_fixture_is_the_specified_layout() {
        let mut p = PROLOGUE.to_vec();
        p.push(3);
        p.extend_from_slice(b"abc");
        assert_eq!(p, PROLOGUE_ABC);
    }

    /// opens() counts every call, faulted or not; an armed open fault fails
    /// exactly `n` opens, then open succeeds again. Broken: a counter that
    /// skips faulted calls, or a fault that fires once or forever.
    fn opens_are_counted_and_faulted<S>()
    where
        S: KemHandshake<Kem: SoftwareKem> + crate::packet::HandshakeSteps<FxTestProvider>,
    {
        let id = FxTestIdentity::<S>::seeded([0x31; 32]);
        assert_eq!(id.opens(), 0);
        assert!(id.open().is_ok());
        assert_eq!(id.opens(), 1);

        id.fail_next_opens(2);
        assert_eq!(id.open().err(), Some(FxOpenFault));
        assert_eq!(id.open().err(), Some(FxOpenFault));
        assert!(
            id.open().is_ok(),
            "the third open after arming two faults succeeds"
        );
        assert_eq!(id.opens(), 4);

        // Re-arming replaces the count.
        id.fail_next_opens(3);
        id.fail_next_opens(1);
        assert_eq!(id.open().err(), Some(FxOpenFault));
        assert!(id.open().is_ok());
        assert_eq!(id.opens(), 6);

        // An open costs no KEM call.
        assert_eq!(id.counter().calls(), 0);
    }

    #[test]
    fn opens_are_counted_and_faulted_768() {
        opens_are_counted_and_faulted::<pq768::Suite>();
    }

    #[test]
    fn opens_are_counted_and_faulted_1024() {
        opens_are_counted_and_faulted::<pq1024::Suite>();
    }

    /// The handshake runs on the identity's providers, the KEM calls land on
    /// its counter (FX-3(6): the initiator one keygen, two decapsulations,
    /// one encapsulation; the responder two encapsulations, one
    /// decapsulation), and each side reads the other's public_static().
    /// Broken: a wrapper that drops a call on the floor or hands out a
    /// provider on a different counter.
    fn handshake_counts<S, F>()
    where
        S: KemHandshake<Kem: SoftwareKem> + crate::packet::HandshakeSteps<FxTestProvider>,
        F: FirstContactSuite<Kem = S::Kem> + FirstContactSteps<FxTestProvider>,
        F::RemoteStatic: PartialEq + ::core::fmt::Debug,
    {
        let ini = FxTestIdentity::<S>::seeded([0x41; 32]);
        let rsp = FxTestIdentity::<S>::seeded([0x42; 32]);
        let (ip, ikey) = ini.open().expect("the initiator opens");
        let (rp, rkey) = rsp.open().expect("the responder opens");
        let secret = secret();

        let i = F::initiator(ip, &PROLOGUE_ABC);
        let r = F::responder(rp, &PROLOGUE_ABC);
        let (m1, i) = F::write_msg1(i, &secret).expect("message 1 is written");
        let r = F::read_msg1(r, &m1, &secret).expect("message 1 is read");
        assert_eq!(
            rsp.counter().calls(),
            0,
            "reading message 1 makes no KEM call"
        );
        let (m2, r) = F::write_msg2(r, rkey).expect("message 2 is written");
        let (claimed_r, i) = F::read_msg2(i, &m2).expect("message 2 is read");
        assert_eq!(&claimed_r, rsp.public_static());
        let (m3, i) = F::write_msg3(i, ikey).expect("message 3 is written");
        let (claimed_i, r) = F::read_msg3(r, &m3).expect("message 3 is read");
        assert_eq!(&claimed_i, ini.public_static());
        let (m4, _rs, _ro) = F::write_msg4(r, epoch()).expect("message 4 is written");
        let (proven_r, _is, _io) = F::read_msg4(i, &m4, epoch()).expect("message 4 is read");
        assert_eq!(&proven_r, rsp.public_static());

        assert_eq!(ini.counter().encaps(), 1);
        assert_eq!(ini.counter().decaps(), 2);
        assert_eq!(rsp.counter().encaps(), 2);
        assert_eq!(rsp.counter().decaps(), 1);
        assert_eq!(ini.opens(), 1);
        assert_eq!(rsp.opens(), 1);
    }

    #[test]
    fn a_handshake_runs_on_the_identity_768() {
        handshake_counts::<pq768::Suite, fx768::Fx>();
    }

    #[test]
    fn a_handshake_runs_on_the_identity_1024() {
        handshake_counts::<pq1024::Suite, fx1024::Fx>();
    }

    /// An armed keygen fault fails write_msg1 (its only provider operation
    /// is the ephemeral key generation, FX-3(6)) with the provider's
    /// Keygen error, exactly `n` times, on a provider handed out before the
    /// fault was armed too. An armed encapsulation fault cannot do this:
    /// message 1 makes no encapsulation. Broken: a keygen fault that is
    /// per-provider only, or that never fires.
    fn keygen_fault_fails_message_1<S, F>()
    where
        S: KemHandshake<Kem: SoftwareKem> + crate::packet::HandshakeSteps<FxTestProvider>,
        F: FirstContactSuite<Kem = S::Kem> + FirstContactSteps<FxTestProvider>,
    {
        let id = FxTestIdentity::<S>::seeded([0x51; 32]);
        let secret = secret();

        // An encapsulation fault does not touch message 1.
        id.counter().fail_next_encaps(1);
        let (p, _key) = id.open().expect("opens");
        assert!(F::write_msg1(F::initiator(p, &PROLOGUE_ABC), &secret).is_ok());
        id.counter().fail_next_encaps(0);

        // Provider handed out first, fault armed after: still fires.
        let (early, _key) = id.open().expect("opens");
        id.fail_next_keygens(2);
        let err = match F::write_msg1(F::initiator(early, &PROLOGUE_ABC), &secret) {
            Ok(_) => panic!("message 1 was written under an armed keygen fault"),
            Err(e) => e,
        };
        match err {
            HandshakeError::Crypto(src) => assert!(
                src
                    .downcast_ref::<FxProviderFault<
                        KemFault<
                            <crate::identity::kem::SoftwareKemProvider as CryptoKeyProvider<
                                S::Kem,
                            >>::Error,
                        >,
                    >>()
                    .is_some_and(|f| matches!(f, FxProviderFault::Keygen)),
                "the error is the keygen fault"
            ),
            other => panic!("expected the provider's error, got {other:?}"),
        }

        let (p, _key) = id.open().expect("opens");
        assert!(F::write_msg1(F::initiator(p, &PROLOGUE_ABC), &secret).is_err());
        let (p, _key) = id.open().expect("opens");
        assert!(
            F::write_msg1(F::initiator(p, &PROLOGUE_ABC), &secret).is_ok(),
            "two faults armed, the third message 1 is written"
        );
    }

    #[test]
    fn a_keygen_fault_fails_message_1_768() {
        keygen_fault_fails_message_1::<pq768::Suite, fx768::Fx>();
    }

    #[test]
    fn a_keygen_fault_fails_message_1_1024() {
        keygen_fault_fails_message_1::<pq1024::Suite, fx1024::Fx>();
    }

    /// Encapsulation and decapsulation faults armed on counter() reach the
    /// provider as the inner fault, and the counter sees the calls. Broken:
    /// a wrapper that keeps its own counter apart from counter().
    fn encaps_and_decaps_faults_pass_through<S>()
    where
        S: KemHandshake<Kem: SoftwareKem> + crate::packet::HandshakeSteps<FxTestProvider>,
    {
        let id = FxTestIdentity::<S>::seeded([0x61; 32]);
        let peer = id.public_static().clone();
        let (mut p, key) = id.open().expect("opens");

        id.counter().fail_next_encaps(1);
        let r = KemProvider::<S::Kem>::encapsulate(&mut p, &peer);
        assert!(matches!(r, Err(FxProviderFault::Inner(KemFault::Injected))));
        assert_eq!(id.counter().encaps(), 1);
        let (ct, _ss) =
            KemProvider::<S::Kem>::encapsulate(&mut p, &peer).expect("the fault fired once");
        assert_eq!(id.counter().encaps(), 2);

        id.counter().fail_next_decaps(1);
        let r = KemProvider::<S::Kem>::decapsulate(&p, &key, &ct);
        assert!(matches!(r, Err(FxProviderFault::Inner(KemFault::Injected))));
        assert_eq!(id.counter().faults_fired(), 1);
        assert!(KemProvider::<S::Kem>::decapsulate(&p, &key, &ct).is_ok());
        assert_eq!(id.counter().decaps(), 2);

        // The public key read forwards too.
        let read = CryptoKeyProvider::<S::Kem>::public_key(&p, &key).expect("public key");
        assert_eq!(read.as_ref(), peer.as_ref());
    }

    #[test]
    fn encaps_and_decaps_faults_pass_through_768() {
        encaps_and_decaps_faults_pass_through::<pq768::Suite>();
    }

    #[test]
    fn encaps_and_decaps_faults_pass_through_1024() {
        encaps_and_decaps_faults_pass_through::<pq1024::Suite>();
    }
}
