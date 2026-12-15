//! The one public bound of a first-contact endpoint's identity:
//! [`FirstContactIdentity`].

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use hiss::provider::KemProvider;
use hiss::psk::Psk;

use crate::config::Config;
use crate::core::first_contact::{FxInitiator, FxResponder};
use crate::identity::Identity;
use crate::packet::first_contact::FxContext;
use crate::packet::{Channel, SessionKeys};
use crate::shell::first_contact::FxCore;

use super::{DeferredProvider, FirstContactSteps};

/// An identity that can serve a first-contact endpoint of the suite `F`:
/// one whose static ML-KEM key belongs to `F`'s parameter set (FX-10(1)).
///
/// This is the bound on the identity of a
/// [`FirstContact`](super::FirstContact) builder. Write it, with
/// [`SessionKeys`] on the suite and [`Wire`](crate::shell::wire::Wire) on
/// the wire, when your code is generic over the identity, the suite or the
/// wire.
///
/// slither implements it for every identity whose suite is an ML-KEM suite
/// on `F`'s parameter set, whatever its cipher and hash: a
/// [`SoftwareKemIdentity`](crate::identity::SoftwareKemIdentity) of a
/// [`kem_channel!`](crate::kem_channel) or
/// [`kem_channel_psk!`](crate::kem_channel_psk) suite, your own ML-KEM
/// [`Identity`], and an `Rc` of any of these. Nothing else implements it,
/// and it cannot be implemented outside slither: it is sealed. An identity
/// of the other parameter set, or of a classical suite, does not meet it.
///
/// An `Rc` of an identity that meets it meets it too, so generic code that
/// holds `J: FirstContactIdentity<F>` may give an endpoint an `Rc<J>`, to
/// share one key between two endpoints.
///
/// Available with the `first-contact` feature.
///
/// # Example
///
/// A responder and an initiator, each generic over the suite, the identity
/// and the wire, written with public names only.
///
/// ```no_run
/// use std::net::SocketAddr;
/// use std::rc::Rc;
/// use std::time::Duration;
///
/// use slither::first_contact::{
///     DialError, FirstContact, FirstContactIdentity, ListenError, SetupError,
/// };
/// use slither::packet::SessionKeys;
/// use slither::prelude::*;
///
/// /// Open a window for two minutes and wait for the initiator.
/// async fn answer<F, J, W>(
///     identity: J,
///     wire: W,
///     secret: Psk,
///     context: &[u8],
/// ) -> Result<Result<Connection<F>, ListenError>, SetupError>
/// where
///     F: SessionKeys + 'static,
///     J: FirstContactIdentity<F> + 'static,
///     W: Wire + 'static,
/// {
///     let listening = FirstContact::<F, J, W>::builder()
///         .identity(identity)
///         .wire(wire)
///         .secret(secret)
///         .context(context)
///         .listen(Duration::from_secs(120))?;
///     Ok(listening.await)
/// }
///
/// /// Dial the responder, refusing a key whose hash is not `expected`. The
/// /// identity is shared through an `Rc`, as with an ordinary endpoint
/// /// that uses the same key.
/// async fn pair<F, J, W>(
///     identity: &Rc<J>,
///     wire: W,
///     secret: Psk,
///     context: &[u8],
///     responder: SocketAddr,
///     hash: impl Fn(&[u8]) -> [u8; 16] + 'static,
///     expected: [u8; 16],
/// ) -> Result<Result<Connection<F>, DialError>, SetupError>
/// where
///     F: SessionKeys<RemoteStatic: AsRef<[u8]>> + 'static,
///     J: FirstContactIdentity<F> + 'static,
///     W: Wire + 'static,
/// {
///     let dialling = FirstContact::<F, Rc<J>, W>::builder()
///         .identity(Rc::clone(identity))
///         .wire(wire)
///         .secret(secret)
///         .context(context)
///         .dial_checked(responder, Duration::from_secs(30), move |claimed| {
///             hash(claimed.as_ref()) == expected
///         })?;
///     Ok(dialling.await)
/// }
/// # fn main() {}
/// ```
pub trait FirstContactIdentity<F>: Identity + sealed::Sealed<F> {}

impl<F, J: sealed::Sealed<F>> FirstContactIdentity<F> for J {}

/// The seal, and the code the bound stands for.
///
/// The bound is carried as an associated-type bound on the identity's
/// provider, `Provider: Fits<F, Suite>`, because such a bound is implied
/// wherever `J: FirstContactIdentity<F>` is written: that is what lets
/// generic code pass an `Rc<J>`, whose provider and suite are `J`'s. The
/// three bounds the cores need are on the one blanket implementation of
/// [`Fits`], which builds the cores; nothing outside it needs them.
pub(crate) mod sealed {
    use super::*;

    /// The seal: implemented for every identity whose provider fits `F`
    /// with the identity's suite.
    pub trait Sealed<F>: Identity<Provider: Fits<F, <Self as Identity>::Suite>> {}

    impl<F, J> Sealed<F> for J where J: Identity<Provider: Fits<F, <J as Identity>::Suite>> {}

    /// A provider `Self` fits the first-contact suite `F` beside the
    /// ordinary suite `S` when `S` is on `F`'s parameter set, `Self` is an
    /// ML-KEM provider of that set, and `F` runs its steps over `Self` in a
    /// deferred cell. Builds the two cores.
    pub trait Fits<F, S> {
        /// The responder's core over `identity`.
        fn responder<J>(identity: J, start: Start) -> CoreBox<F>
        where
            J: Identity<Suite = S, Provider = Self> + 'static,
            F: SessionKeys + 'static;

        /// The initiator's core over `identity`, dialling `peer`.
        fn initiator<J>(identity: J, start: Start, peer: SocketAddr) -> CoreBox<F>
        where
            J: Identity<Suite = S, Provider = Self> + 'static,
            F: SessionKeys + 'static;
    }

    impl<F, S, P> Fits<F, S> for P
    where
        S: Channel<Curve = F::Kem>,
        P: KemProvider<F::Kem>,
        F: FirstContactSteps<DeferredProvider<P>>,
    {
        fn responder<J>(identity: J, start: Start) -> CoreBox<F>
        where
            J: Identity<Suite = S, Provider = Self> + 'static,
            F: SessionKeys + 'static,
        {
            let Start {
                now,
                secret,
                context,
                window,
                config,
                seed,
            } = start;
            CoreBox(Box::new(FxResponder::<F, J>::new_boxed(
                now, identity, secret, context, window, &config, seed,
            )))
        }

        fn initiator<J>(identity: J, start: Start, peer: SocketAddr) -> CoreBox<F>
        where
            J: Identity<Suite = S, Provider = Self> + 'static,
            F: SessionKeys + 'static,
        {
            let Start {
                now,
                secret,
                context,
                window,
                config,
                seed,
            } = start;
            CoreBox(Box::new(FxInitiator::<F, J>::new_boxed(
                now, identity, secret, context, peer, window, &config, seed,
            )))
        }
    }

    /// What a core starts from, once the setup is checked.
    pub struct Start {
        pub(crate) now: Instant,
        pub(crate) secret: Box<Psk>,
        pub(crate) context: FxContext,
        pub(crate) window: Duration,
        pub(crate) config: Config,
        pub(crate) seed: [u8; 32],
    }

    /// A first-contact core, either role, behind the driver's face.
    pub struct CoreBox<F: SessionKeys>(pub(crate) Box<dyn FxCore<F>>);
}
