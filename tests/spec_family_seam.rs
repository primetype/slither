//! Acceptance test C1 of the family seam, from outside the crate: the
//! forms a classical (DH) consumer writes keep compiling and holding once
//! the seven steps move off `Handshake`. Public API only; no test-util.
//!
//! Broken: the rung types, `Psk` or `Transport` moved off `Handshake`;
//! `INIT_PACKET_LEN` changed.

use std::net::SocketAddr;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use slither::error::ConnectError;
use slither::identity::{Identity, PublicKeyOf, SoftwareIdentity, SoftwareProvider};
use slither::packet::{Channel, Handshake, ReferenceSuite};
use slither::shell;

/// A function generic over the suite that names its key, its transport and
/// its seal half.
fn names_the_suite_types<S: Handshake>(
    psk: Option<S::Psk>,
    transport: Option<S::Transport>,
    seal: Option<S::Seal>,
) -> usize {
    usize::from(psk.is_some()) + usize::from(transport.is_some()) + usize::from(seal.is_some())
}

/// The staged rung, on the reference suite and the software provider.
type Intro = <ReferenceSuite as Handshake>::Msg1Intro<SoftwareProvider>;

/// The reference suite's transport.
type Transport = <ReferenceSuite as Handshake>::Transport;

/// A consumer's node, generic over its identity.
struct Node<I: Identity> {
    ep: shell::Endpoint<I>,
}

impl<I: Identity> Node<I> {
    async fn next(&self) -> Option<shell::Intro<I>> {
        self.ep.accept().await
    }
}

impl<I: Identity> Node<I>
where
    I::Suite: Handshake<Psk = ()>,
{
    fn dial(
        &self,
        to: SocketAddr,
        pk: PublicKeyOf<I>,
    ) -> Result<shell::Connecting<I>, ConnectError> {
        self.ep.connect(to, pk)
    }
}

#[test]
fn dh_consumer_forms_keep_compiling() {
    assert_eq!(
        names_the_suite_types::<ReferenceSuite>(Some(()), None, None),
        1
    );
    let _: Option<Intro> = None;
    let _: Option<Transport> = None;

    // The node's verbs, instantiated on the reference suite.
    type RefNode = Node<SoftwareIdentity<ReferenceSuite>>;
    let _ = std::hint::black_box(RefNode::next);
    let _ = std::hint::black_box(RefNode::dial);

    assert!(
        SoftwareIdentity::<ReferenceSuite>::generate(ChaCha20Rng::from_seed([7u8; 32])).is_ok(),
        "a software identity generates on the reference suite"
    );
    assert_eq!(
        (
            <ReferenceSuite as Channel>::INIT_PACKET_LEN,
            <ReferenceSuite as Channel>::RESP_PACKET_LEN,
            <ReferenceSuite as Channel>::AEAD_TAG_LEN,
        ),
        (196, 107, 16)
    );
}
