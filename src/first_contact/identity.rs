//! One static key, two endpoints: an [`Identity`] shared through an [`Rc`].

use std::rc::Rc;

use crate::identity::{Identity, PrivateKeyOf, PublicKeyOf};

/// An identity shared through an `Rc` is an identity: the same static key
/// serves an ordinary KEM endpoint and a first-contact endpoint at the same
/// time (FX-10(1)).
///
/// Wrap your one identity in an `Rc` and give a clone to each builder:
/// [`Endpoint::builder`](crate::shell::Endpoint::builder) and
/// [`FirstContact::builder`](super::FirstContact::builder). Nothing is copied
/// and no private key leaves the identity: every handshake still calls the
/// wrapped identity's own [`open`](Identity::open), and
/// [`public_static`](Identity::public_static) reads its key.
///
/// The two endpoints run on one `LocalSet` thread, so their calls to `open`
/// never overlap. The pointer is `Rc`, not `Arc`: an identity need not be
/// `Send`, and nothing on this path is.
///
/// Available with the `first-contact` feature.
///
/// ```
/// use std::rc::Rc;
///
/// use rand_chacha::ChaCha20Rng;
/// use rand_chacha::rand_core::SeedableRng;
/// use slither::identity::{Identity, SoftwareKemIdentity};
///
/// slither::kem_channel! {
///     pub Pq<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let mut seed = [0u8; 32];
/// # getrandom::fill(&mut seed)?;
/// let identity = Rc::new(SoftwareKemIdentity::<Pq>::generate(ChaCha20Rng::from_seed(seed))?);
/// let for_endpoint = Rc::clone(&identity);
/// let for_first_contact = Rc::clone(&identity);
/// // Both handles read the one key.
/// assert_eq!(
///     for_endpoint.public_static().as_ref(),
///     for_first_contact.public_static().as_ref(),
/// );
/// # Ok(())
/// # }
/// ```
impl<I: Identity> Identity for Rc<I> {
    type Suite = I::Suite;
    type Provider = I::Provider;
    type Error = I::Error;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        I::public_static(self)
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        I::open(self)
    }
}
